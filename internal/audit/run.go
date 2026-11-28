package audit

import (
	"context"
	"strconv"
	"sync/atomic"
	"time"
)

// Run performs the background work until ctx is done: periodic checkpoints (every 5 minutes or
// 1000 events), seal epoch rollover, sink delivery and heartbeats, lag monitoring, incremental
// (hourly) and full (daily) verification and retention.
func (l *Log) Run(ctx context.Context) error {
	l.startSinks(ctx)
	defer l.stopSinks()

	cpTick := time.NewTicker(l.tune.checkpointInterval)
	defer cpTick.Stop()
	lagTick := time.NewTicker(15 * time.Second)
	defer lagTick.Stop()
	verifyTick := time.NewTicker(l.tune.verifyInterval)
	defer verifyTick.Stop()
	retTick := time.NewTicker(l.tune.retentionInterval)
	defer retTick.Stop()
	setTick := time.NewTicker(time.Minute)
	defer setTick.Stop()

	var jobBusy atomic.Bool
	job := func(name string, f func(context.Context)) {
		if !jobBusy.CompareAndSwap(false, true) {
			return
		}
		l.bg.Add(1)
		go func() {
			defer l.bg.Done()
			defer jobBusy.Store(false)
			f(ctx)
		}()
	}
	verify := func(ctx context.Context) {
		full := l.fullVerifyDue(ctx)
		if _, err := l.Verify(ctx, full); err != nil && ctx.Err() == nil {
			l.log.Error("audit verification error", "full", full, "err", err)
		}
		if full {
			_ = writeMeta(ctx, l.db, map[string]string{"last_full_verify": strconv.FormatInt(l.now().Unix(), 10)})
		}
	}
	job("verify", verify)

	for {
		l.mu.Lock()
		next := l.seal.nextEpochAt()
		l.mu.Unlock()
		epochTimer := time.NewTimer(max(time.Until(next), time.Second))
		select {
		case <-ctx.Done():
			epochTimer.Stop()
			return nil
		case <-epochTimer.C:
			l.withLock(ctx, "seal rollover", func(now time.Time) error { return l.rolloverLocked(ctx, now) })
		case <-cpTick.C:
			l.withLock(ctx, "checkpoint", func(now time.Time) error {
				_, err := l.checkpointLocked(ctx, now, "interval", false)
				return err
			})
		case <-l.cpSignal:
			l.withLock(ctx, "checkpoint", func(now time.Time) error {
				if l.lastCP != nil && l.head.Seq-l.lastCP.seq < l.tune.checkpointEvents {
					return nil
				}
				_, err := l.checkpointLocked(ctx, now, "events", false)
				return err
			})
		case <-lagTick.C:
			l.checkLag(ctx)
		case <-verifyTick.C:
			job("verify", verify)
		case <-retTick.C:
			job("retention", func(ctx context.Context) {
				if _, err := l.Prune(ctx); err != nil && ctx.Err() == nil {
					l.log.Error("audit retention failed", "err", err)
				}
			})
		case <-setTick.C:
			var u string
			if err := l.o.Settings.GetSetting(ctx, SettingTSAURL, &u); err == nil {
				l.mu.Lock()
				l.tsaURL = u
				l.mu.Unlock()
			}
		}
		epochTimer.Stop()
	}
}

func (l *Log) withLock(ctx context.Context, what string, f func(now time.Time) error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	if err := f(l.now().UTC()); err != nil && ctx.Err() == nil {
		l.log.Error("audit "+what+" failed", "err", err)
		l.alert(ctx, SevHigh, "Audit "+what+" failed", err.Error())
	}
}

func (l *Log) fullVerifyDue(ctx context.Context) bool {
	m, err := readMeta(ctx, l.db)
	if err != nil {
		return true
	}
	last, _ := strconv.ParseInt(m["last_full_verify"], 10, 64)
	return l.now().Sub(time.Unix(last, 0)) >= l.tune.fullVerifyInterval
}
