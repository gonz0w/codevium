// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/gonz0w/codevium/internal/serverclient"
)

func prepareProfile(args []string, out, diagnostic io.Writer) error {
	flags := flag.NewFlagSet("prepare-profile", flag.ContinueOnError)
	flags.SetOutput(diagnostic)
	certificate := flags.String("client-certificate", "", "existing private certificate path; reference only")
	key := flags.String("client-key", "", "existing private key path; never read by preparation")
	roots := flags.String("root-ca", "", "explicit public server CA PEM file, at most 1 MiB")
	endpoint := flags.String("endpoint", "", "explicit HTTPS origin")
	output := flags.String("out", "", "fresh absolute private profile file; never overwritten")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *certificate == "" || *key == "" || *roots == "" || *endpoint == "" || *output == "" || flags.NArg() != 0 {
		return errors.New("explicit certificate/key references, root CA, endpoint and output required; positional arguments unsupported")
	}
	body, err := serverclient.PrepareProfile(*certificate, *key, *roots, *endpoint)
	if err != nil {
		return err
	}
	if err = writePreparedClientFile(*output, body); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		ProfileFile string `json:"profile_file"`
	}{*output})
}
