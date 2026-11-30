package plugin

import "sync"

// EventSink принимает доменные события модулей (бан, лимит и т.п.) и
// публикует их через настроенные вебхуки/NATS. Реализация обязана не
// блокировать вызывающего: события идут через ограниченную очередь.
type EventSink interface {
	PublishEvent(name string, fields map[string]any)
}

var (
	eventMu   sync.RWMutex
	eventSink EventSink
)

// SetEventSink устанавливает приёмник событий; nil — выключить.
func SetEventSink(s EventSink) {
	eventMu.Lock()
	eventSink = s
	eventMu.Unlock()
}

// PublishEvent публикует событие модуля, если приёмник настроен.
func PublishEvent(name string, fields map[string]any) {
	eventMu.RLock()
	s := eventSink
	eventMu.RUnlock()
	if s != nil {
		s.PublishEvent(name, fields)
	}
}
