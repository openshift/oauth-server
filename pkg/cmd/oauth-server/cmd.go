package oauth_server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	serveroptions "k8s.io/apiserver/pkg/server/options"
	"k8s.io/klog/v2"

	"github.com/openshift/library-go/pkg/serviceability"

	"github.com/openshift/oauth-server/pkg/audit"
	"github.com/openshift/oauth-server/pkg/oauthserver"
)

type OsinServerOptions struct {
	ConfigFile string
	Audit      *serveroptions.AuditOptions
}

func NewOsinServerCommand(ctx context.Context, _, errout io.Writer) (*cobra.Command, error) {
	options := &OsinServerOptions{
		Audit: serveroptions.NewAuditOptions(),
	}

	cmd := &cobra.Command{
		Use:   "osinserver",
		Short: "Launch OpenShift osin server",
		Run: func(c *cobra.Command, args []string) {
			if err := options.Validate(); err != nil {
				klog.Fatal(err)
			}

			serviceability.StartProfiler()

			if err := options.RunOsinServer(ctx); err != nil {
				if kerrors.IsInvalid(err) {
					if details := err.(*kerrors.StatusError).ErrStatus.Details; details != nil {
						fmt.Fprintf(errout, "Invalid %s %s\n", details.Kind, details.Name)
						for _, cause := range details.Causes {
							fmt.Fprintf(errout, "  %s: %s\n", cause.Field, cause.Message)
						}
						os.Exit(255)
					}
				}
				klog.Fatal(err)
			}
		},
	}

	// Handle Flags
	flags := cmd.Flags()
	options.Audit.AddFlags(flags)

	flags.StringVar(&options.ConfigFile, "config", "", "Location of the osin configuration file to run from.")
	if err := cmd.MarkFlagFilename("config", "yaml", "yml"); err != nil {
		return nil, err
	}
	if err := cmd.MarkFlagRequired("config"); err != nil {
		return nil, err
	}

	return cmd, nil
}

func (o *OsinServerOptions) Validate() error {
	if len(o.ConfigFile) == 0 {
		return errors.New("--config is required for this command")
	}

	if o.Audit != nil && o.Audit.PolicyFile != "" {
		return audit.Validate(o.Audit.PolicyFile)
	}

	return nil
}

func (o *OsinServerOptions) RunOsinServer(ctx context.Context) error {
	configContent, err := os.ReadFile(o.ConfigFile)
	if err != nil {
		return err
	}

	config, err := oauthserver.DecodeOsinServerConfig(configContent)
	if err != nil {
		return err
	}

	return RunOsinServer(ctx, o.ConfigFile, config, o.Audit)
}
