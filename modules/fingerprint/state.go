package fingerprint

import (
	"encoding/json"
	"expvar"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// banRecord — одна запись в файле состояния.
type banRecord struct {
	Kind  string    `json:"kind"` // ip | ja4
	Value string    `json:"value"`
	Until time.Time `json:"until"`
}

type stateSnapshot struct {
	Bans []banRecord `json:"bans"`
}

var (
	stateWrites = expvar.NewInt("fingerprint_state_writes_total")
	stateErrors = expvar.NewInt("fingerprint_state_write_errors_total")
	stateLoaded = expvar.NewInt("fingerprint_state_loaded_total")
)

const (
	defaultStateDebounce = 300 * time.Millisecond
	minStateInterval     = time.Second
)

// stateStore пишет баны в файл в фоне: запрос только поднимает флаг и будит
// писателя, диск и rename остаются вне горячего пути и вне мьютекса карты.
type stateStore struct {
	path     string
	bans     *banList
	wake     chan struct{}
	stop     chan struct{}
	debounce time.Duration
	minEvery time.Duration

	startOnce sync.Once
	stopOnce  sync.Once
	wg        sync.WaitGroup
	dirty     atomic.Bool

	lastWrite time.Time
}

func newStateStore(path string, bans *banList) *stateStore {
	return &stateStore{
		path:     path,
		bans:     bans,
		wake:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		debounce: defaultStateDebounce,
		minEvery: minStateInterval,
	}
}

// load поднимает активные баны из файла. Ошибка не валит старт шлюза:
// доступность важнее сохранённого состояния.
func (s *stateStore) load() {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if !os.IsNotExist(err) {
			stateErrors.Add(1)
		}
		return
	}
	var snap stateSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		stateErrors.Add(1)
		return
	}
	now := time.Now()
	var loaded int64
	for _, r := range snap.Bans {
		if !r.Until.After(now) {
			continue
		}
		var kind uint8
		switch r.Kind {
		case "ip":
			kind = banKindIP
		case "ja4":
			kind = banKindJA4
		default:
			continue
		}
		s.bans.banUntil(banKey{kind, r.Value}, r.Until)
		loaded++
	}
	stateLoaded.Add(loaded)
}

func (s *stateStore) start() {
	s.startOnce.Do(func() {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.run()
		}()
	})
}

// touch зовётся из обработчика: только флаг и неблокирующий сигнал.
func (s *stateStore) touch() {
	if s == nil {
		return
	}
	s.dirty.Store(true)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *stateStore) close() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() { close(s.stop) })
	s.wg.Wait()
}

func (s *stateStore) run() {
	for {
		select {
		case <-s.stop:
			s.flush(true)
			return
		case <-s.wake:
		}
		// Дебаунс: пачка банов схлопывается в одну запись.
		timer := time.NewTimer(s.debounce)
	wait:
		for {
			select {
			case <-s.stop:
				timer.Stop()
				s.flush(true)
				return
			case <-s.wake:
				// Пришло ещё — окно не продлеваем: запись будет по таймеру.
			case <-timer.C:
				break wait
			}
		}
		// Не чаще одной записи в секунду, даже под постоянным потоком банов.
		if d := s.minEvery - time.Since(s.lastWrite); d > 0 {
			retry := time.NewTimer(d)
			select {
			case <-s.stop:
				retry.Stop()
				s.flush(true)
				return
			case <-retry.C:
			}
		}
		s.flush(false)
	}
}

// flush снимает снапшот под мьютексом карты и пишет файл уже без блокировок.
func (s *stateStore) flush(force bool) {
	if !force && !s.dirty.Swap(false) {
		return
	}
	recs := s.bans.snapshot(time.Now())
	data, err := json.Marshal(stateSnapshot{Bans: recs})
	if err != nil {
		stateErrors.Add(1)
		s.dirty.Store(true)
		s.touch()
		return
	}
	dir := filepath.Dir(s.path)
	_, statErr := os.Stat(dir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		stateErrors.Add(1)
		s.dirty.Store(true)
		s.touch()
		return
	}
	// Права фиксируем только на созданном нами каталоге: чужой общий каталог
	// (/var/lib/api-gateway, /tmp) сужать нельзя.
	if os.IsNotExist(statErr) {
		_ = os.Chmod(dir, 0o750)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		stateErrors.Add(1)
		s.dirty.Store(true)
		s.touch()
		return
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, s.path); err != nil {
		stateErrors.Add(1)
		s.dirty.Store(true)
		s.touch()
		return
	}
	s.lastWrite = time.Now()
	stateWrites.Add(1)
}
