package proxy

import (
	"expvar"
	"sync"
	"time"
)

// moduleEventQueue — предел очереди событий модулей. Переполнение означает
// медленного потребителя: событие теряется, растёт счётчик, запрос не ждёт.
const moduleEventQueue = 256

var (
	moduleEventsDropped   = expvar.NewInt("fingerprint_events_dropped_total")
	moduleEventsPublished = expvar.NewInt("fingerprint_events_published_total")
)

// moduleEventSink публикует доменные события модулей через Publisher.
// PublishEvent вызывается из обработчика запроса, поэтому только
// неблокирующая отправка в очередь; транспорт работает в отдельной горутине.
type moduleEventSink struct {
	pub *Publisher
	ch  chan ModuleEvent

	mu     sync.RWMutex
	closed bool
	wg     sync.WaitGroup
}

func newModuleEventSink(pub *Publisher) *moduleEventSink {
	s := &moduleEventSink{pub: pub, ch: make(chan ModuleEvent, moduleEventQueue)}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.run()
	}()
	return s
}

func (s *moduleEventSink) PublishEvent(name string, fields map[string]any) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return
	}
	select {
	case s.ch <- ModuleEvent{Event: name, Timestamp: time.Now().UTC(), Fields: fields}:
	default:
		moduleEventsDropped.Add(1)
	}
}

func (s *moduleEventSink) run() {
	for ev := range s.ch {
		s.pub.PublishModuleEvent(ev)
		moduleEventsPublished.Add(1)
	}
}

func (s *moduleEventSink) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	close(s.ch)
	s.wg.Wait()
}
