// Copyright © 2026 Meroxa, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:generate conn-sdk-cli specgen

// Package syslog is the Conduit syslog source: RELP, TCP (RFC 6587), TLS
// (RFC 5425) and UDP (RFC 5426) listeners, parsing RFC 5424, RFC 3164 or raw
// messages with the shared syslogparse package.
//
// Invariant 1: a RELP response is sent only from Source.Ack. TCP, TLS and UDP
// have no acknowledgment and RELP loses the sender's window when the sender
// restarts, so each opens only with the opt-in that names its loss.
package syslog

import (
	_ "embed"

	sdk "github.com/conduitio/conduit-connector-sdk"
)

//go:embed connector.yaml
var specs string

var version = "(devel)"

// Connector combines the constructors of the plugin. The syslog connector is a
// source only.
var Connector = sdk.Connector{
	NewSpecification: sdk.YAMLSpecification(specs, version),
	NewSource:        NewSource,
}
