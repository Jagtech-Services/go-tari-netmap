package main

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/Jagtech-Services/go-tari-netmap/internal/remotestore"
)

// Take one consistent sample for all of the gauges and counters in a scrape.
type deliveryCollector struct {
	store                                                   *remotestore.Store
	pending, bytes, inFlight, oldest, lastSuccess, lastSeed *prometheus.Desc
	rejected, centralRejected, discarded                    *prometheus.Desc
}

func (m *responderMetrics) registerDelivery(store *remotestore.Store) {
	prefix := "netmap_" + m.network + "_p2p_responder_"
	desc := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc(prefix+name, help, labels, nil)
	}
	m.registry.MustRegister(&deliveryCollector{
		store:           store,
		pending:         desc("report_pending_records", "Unacknowledged records, including those in flight."),
		bytes:           desc("report_pending_bytes", "Encoded size of unacknowledged records, excluding request envelopes."),
		inFlight:        desc("report_in_flight_records", "Pending records in the current HTTP request."),
		oldest:          desc("report_oldest_pending_age_seconds", "Age of the oldest unacknowledged record, zero when empty."),
		lastSuccess:     desc("report_last_successful_flush_timestamp_seconds", "Last successful report POST, Unix seconds or zero before the first acknowledgement."),
		lastSeed:        desc("seed_last_successful_refresh_timestamp_seconds", "Last valid seed snapshot, Unix seconds or zero before the first refresh."),
		rejected:        desc("report_rejected_records_total", "New records refused at the queue capacity limit."),
		centralRejected: desc("report_central_rejected_records_total", "Records permanently rejected in acknowledged reports by the central API."),
		discarded:       desc("report_discarded_records_total", "Unacknowledged records discarded after acceptance.", "reason"),
	})
}

func (c *deliveryCollector) Describe(ch chan<- *prometheus.Desc) {
	prometheus.DescribeByCollect(c, ch)
}

func (c *deliveryCollector) Collect(ch chan<- prometheus.Metric) {
	timestamp := func(t time.Time) float64 {
		if t.IsZero() {
			return 0
		}
		return float64(t.Unix())
	}
	s := c.store.DeliveryStats()
	ch <- prometheus.MustNewConstMetric(c.pending, prometheus.GaugeValue, float64(s.Pending))
	ch <- prometheus.MustNewConstMetric(c.bytes, prometheus.GaugeValue, float64(s.PendingBytes))
	ch <- prometheus.MustNewConstMetric(c.inFlight, prometheus.GaugeValue, float64(s.InFlight))
	ch <- prometheus.MustNewConstMetric(c.oldest, prometheus.GaugeValue, s.OldestAge.Seconds())
	ch <- prometheus.MustNewConstMetric(c.lastSuccess, prometheus.GaugeValue, timestamp(s.LastSuccess))
	ch <- prometheus.MustNewConstMetric(c.lastSeed, prometheus.GaugeValue, timestamp(s.LastSeedRefresh))
	ch <- prometheus.MustNewConstMetric(c.rejected, prometheus.CounterValue, float64(s.Rejected))
	ch <- prometheus.MustNewConstMetric(c.centralRejected, prometheus.CounterValue, float64(s.CentralRejected))
	ch <- prometheus.MustNewConstMetric(c.discarded, prometheus.CounterValue, float64(s.Expired), "expired")
	ch <- prometheus.MustNewConstMetric(c.discarded, prometheus.CounterValue, float64(s.Abandoned), "shutdown")
}
