package main

import (
	syslog "github.com/conduitio/conduit-connector-syslog"
	sdk "github.com/conduitio/conduit-connector-sdk"
)

func main() {
	sdk.Serve(syslog.Connector)
}
