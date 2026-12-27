package airplay

import "sync"

type canvasSize struct{ width, height int }

type canvasRuntime interface {
	setCanvas(width, height int) error
}

func supportsLiveCanvas(encoder string) bool {
	return encoder == "x264enc" || encoder == "x265enc" || encoder == "openh264enc"
}

// One encoder serves every sink of a broadcast. Keep the initial limits for
// receivers that have not changed their display and restore them on rejoin.
type liveCanvas struct {
	mu                sync.Mutex
	runtime           canvasRuntime
	source            *ScreenCapture
	original, current canvasSize
	receivers         map[*MirrorSession]canvasSize
}

func (c *liveCanvas) attach(s *MirrorSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.receivers[s] = c.original
	c.refreshLocked(s)
}

func (c *liveCanvas) detach(s *MirrorSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.receivers, s)
	if len(c.receivers) > 0 {
		c.applyLocked()
	}
}

func (c *liveCanvas) refresh(s *MirrorSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, attached := c.receivers[s]; attached {
		c.refreshLocked(s)
	}
}

func (c *liveCanvas) refreshLocked(s *MirrorSession) {
	if e := s.events; e != nil {
		e.mu.Lock()
		if e.displayChanged {
			// Keep the negotiated bitstream type and any user resolution cap.
			v, err := e.info.selectVideoTarget(s.videoCodec, false, e.targetWidth, e.targetHeight)
			if err == nil && v.width >= 16 && v.height >= 16 && v.width <= 3840 && v.height <= 2160 {
				c.receivers[s] = canvasSize{v.width, v.height}
			}
		}
		e.mu.Unlock()
	}
	c.applyLocked()
}

func (c *liveCanvas) applyLocked() {
	var size canvasSize
	for _, limit := range c.receivers {
		if size.width == 0 {
			size = limit
			continue
		}
		size.width = min(size.width, limit.width)
		size.height = min(size.height, limit.height)
	}
	if size == c.current {
		return
	}
	if err := c.runtime.setCanvas(size.width, size.height); err != nil {
		dbg("[CAPTURE] keeping current canvas: %v", err)
		return
	}
	c.current = size
	c.source.formatMu.Lock()
	c.source.format.Width, c.source.format.Height = size.width, size.height
	c.source.formatMu.Unlock()
}
