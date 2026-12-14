package main

import (
	sdk "github.com/conduitio/conduit-connector-sdk"
	syslog "github.com/conduitio/conduit-connector-syslog"
)

func main() {
	sdk.Serve(syslog.Connector)
}
