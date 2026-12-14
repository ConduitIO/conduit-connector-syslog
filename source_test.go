package syslog_test

import (
	"context"
	"testing"

	syslog "github.com/conduitio/conduit-connector-syslog"
	"github.com/matryer/is"
)

func TestTeardownSource_NoOpen(t *testing.T) {
	is := is.New(t)
	con := syslog.NewSource()
	err := con.Teardown(context.Background())
	is.NoErr(err)
}
