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

package syslog

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	sdk "github.com/conduitio/conduit-connector-sdk"
)

// MetricUDPSocketOverflow is the number of datagrams the kernel dropped
// because the UDP socket buffer was full (SO_RXQ_OVFL). Network loss is not
// counted: it cannot be observed.
const MetricUDPSocketOverflow = "conduit_syslog_udp_socket_overflow_total"

const (
	typCounter = "counter"
	typGauge   = "gauge"
)

type stats struct {
	read          atomic.Uint64
	acked         atomic.Uint64
	parseFailures atomic.Uint64
	udpOverflow   atomic.Uint64
}

// setOverflow records the socket's cumulative drop count, which the kernel
// reports with each datagram read after a drop. It only ever grows.
func (s *stats) setOverflow(ctx context.Context, v uint64) {
	for {
		cur := s.udpOverflow.Load()
		if v <= cur {
			return
		}
		if s.udpOverflow.CompareAndSwap(cur, v) {
			sdk.Logger(ctx).Warn().Str("metric", MetricUDPSocketOverflow).Uint64("value", v).Uint64("delta", v-cur).
				Msg("the UDP socket buffer overflowed and the kernel dropped datagrams; raise udp.readBufferBytes or reduce pipeline lag")
			return
		}
	}
}

// UDPSocketOverflow returns conduit_syslog_udp_socket_overflow_total.
func (s *Source) UDPSocketOverflow() uint64 { return s.stats.udpOverflow.Load() }

type metricsServer struct {
	srv *http.Server
}

func startMetrics(ctx context.Context, addr string, s *Source) (*metricsServer, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		labels := fmt.Sprintf(`{transport=%q}`, s.config.Transport)
		for _, m := range []struct {
			name, typ, help string
			v               uint64
		}{
			{"conduit_syslog_records_read_total", typCounter, "Records handed to the pipeline.", s.stats.read.Load()},
			{"conduit_syslog_records_acked_total", typCounter, "Records acked by the pipeline.", s.stats.acked.Load()},
			{"conduit_syslog_records_in_flight", typGauge, "Records queued or handed out and not yet acked.", uint64(s.inFlight())}, //nolint:gosec // a length, never negative
			{"conduit_syslog_parse_failures_total", typCounter, "Messages that failed framing or parsing.", s.stats.parseFailures.Load()},
			{MetricUDPSocketOverflow, typCounter, "Datagrams dropped at the UDP socket buffer (SO_RXQ_OVFL). Network loss is not counted.", s.stats.udpOverflow.Load()},
		} {
			_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s%s %d\n", m.name, m.help, m.name, m.typ, m.name, labels, m.v)
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return &metricsServer{srv: srv}, nil
}

func (m *metricsServer) close(ctx context.Context) {
	_ = m.srv.Shutdown(ctx)
}

// Close implements io.Closer.
func (m *metricsServer) Close() error {
	if err := m.srv.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("metrics: %w", err)
	}
	return nil
}
