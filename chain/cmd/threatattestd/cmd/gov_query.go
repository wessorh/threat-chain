// Copyright (c) 2026 by Support Intelligence, Inc. All rights reserved.

package cmd

import (
	"fmt"
	"strconv"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	govv1 "github.com/cosmos/cosmos-sdk/x/gov/types/v1"
	"github.com/spf13/cobra"
)

// govQueryCmds returns the query subcommands for the x/gov module.
//
// Cosmos SDK v0.55 generates the gov query commands via AutoCLI rather than a
// hand-written `govclient.GetQueryCmd`. This reconstructs that command set
// manually so `threatattestd q gov ...` works without the AutoCLI reflection
// service — mirroring bank_query.go for the bank module.
func govQueryCmds() *cobra.Command {
	cmd := &cobra.Command{
		Use:                        "gov",
		Short:                      "Querying commands for the governance module",
		DisableFlagParsing:         false,
		SuggestionsMinimumDistance: 2,
		RunE:                       client.ValidateCmd,
	}
	cmd.AddCommand(
		govProposalCmd(),
		govProposalsCmd(),
		govParamsCmd(),
		govDepositsCmd(),
		govVotesCmd(),
		govTallyCmd(),
	)
	return cmd
}

// govProposalCmd queries a single proposal by id.
func govProposalCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "proposal [proposal-id]",
		Short: "Query details of a single proposal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}
			id, err := strconv.ParseUint(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("invalid proposal-id: %w", err)
			}
			res, err := govv1.NewQueryClient(clientCtx).Proposal(cmd.Context(),
				&govv1.QueryProposalRequest{ProposalId: id})
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(res)
		},
	}
	flags.AddQueryFlagsToCmd(cmd)
	return cmd
}

// govProposalsCmd lists proposals, optionally filtered.
func govProposalsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "proposals",
		Short: "Query all proposals, optionally filtered by --status, --voter or --depositor",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}
			pageReq, err := client.ReadPageRequest(cmd.Flags())
			if err != nil {
				return err
			}

			statusStr, _ := cmd.Flags().GetString("status")
			var status govv1.ProposalStatus
			if statusStr != "" {
				v, ok := govv1.ProposalStatus_value[statusStr]
				if !ok {
					return fmt.Errorf("invalid --status %q", statusStr)
				}
				status = govv1.ProposalStatus(v)
			}
			voter, _ := cmd.Flags().GetString("voter")
			depositor, _ := cmd.Flags().GetString("depositor")

			res, err := govv1.NewQueryClient(clientCtx).Proposals(cmd.Context(),
				&govv1.QueryProposalsRequest{
					ProposalStatus: status,
					Voter:          voter,
					Depositor:      depositor,
					Pagination:     pageReq,
				})
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(res)
		},
	}
	cmd.Flags().String("status", "", "filter by proposal status (e.g. PROPOSAL_STATUS_VOTING_PERIOD)")
	cmd.Flags().String("voter", "", "filter by voter address")
	cmd.Flags().String("depositor", "", "filter by depositor address")
	flags.AddPaginationFlagsToCmd(cmd, cmd.Use)
	flags.AddQueryFlagsToCmd(cmd)
	return cmd
}

// govParamsCmd queries governance parameters (voting, tallying or deposit).
func govParamsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "params [params-type]",
		Short: "Query governance parameters (voting|tallying|deposit)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}
			paramsType := ""
			if len(args) > 0 {
				paramsType = args[0]
			}
			res, err := govv1.NewQueryClient(clientCtx).Params(cmd.Context(),
				&govv1.QueryParamsRequest{ParamsType: paramsType})
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(res)
		},
	}
	flags.AddQueryFlagsToCmd(cmd)
	return cmd
}

// govDepositsCmd queries all deposits on a proposal.
func govDepositsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "deposits [proposal-id]",
		Short: "Query all deposits of a proposal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}
			id, err := strconv.ParseUint(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("invalid proposal-id: %w", err)
			}
			res, err := govv1.NewQueryClient(clientCtx).Deposits(cmd.Context(),
				&govv1.QueryDepositsRequest{ProposalId: id})
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(res)
		},
	}
	flags.AddQueryFlagsToCmd(cmd)
	return cmd
}

// govVotesCmd queries all votes on a proposal.
func govVotesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "votes [proposal-id]",
		Short: "Query all votes of a proposal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}
			id, err := strconv.ParseUint(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("invalid proposal-id: %w", err)
			}
			res, err := govv1.NewQueryClient(clientCtx).Votes(cmd.Context(),
				&govv1.QueryVotesRequest{ProposalId: id})
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(res)
		},
	}
	flags.AddQueryFlagsToCmd(cmd)
	return cmd
}

// govTallyCmd queries the tally result of a proposal.
func govTallyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tally [proposal-id]",
		Short: "Query the tally result of a proposal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			clientCtx, err := client.GetClientQueryContext(cmd)
			if err != nil {
				return err
			}
			id, err := strconv.ParseUint(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("invalid proposal-id: %w", err)
			}
			res, err := govv1.NewQueryClient(clientCtx).TallyResult(cmd.Context(),
				&govv1.QueryTallyResultRequest{ProposalId: id})
			if err != nil {
				return err
			}
			return clientCtx.PrintProto(res)
		},
	}
	flags.AddQueryFlagsToCmd(cmd)
	return cmd
}
