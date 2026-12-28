package airplay

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// Run the actual release executable, including its platform encoders. The
// receiver checks the wire stream without needing a display or audio device.
func TestPackagedSenderLoopback(t *testing.T) {
	binary := os.Getenv("DOUBLETAKE_TEST_SENDER")
	if binary == "" {
		t.Skip("set DOUBLETAKE_TEST_SENDER to the unpacked sender executable")
	}
	for _, profile := range []ReceiverProfile{ReceiverProfileModern, ReceiverProfileUxPlay} {
		t.Run(string(profile), func(t *testing.T) {
			server, err := NewReceiverServer(ReceiverConfig{
				ListenAddress: "127.0.0.1:0", Profile: profile, ForceNTP: true,
				DisplayWidth: 320, DisplayHeight: 192, Logger: log.New(io.Discard, "", 0),
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			served := make(chan error, 1)
			go func() { served <- server.Serve(ctx) }()
			defer func() {
				cancel()
				_ = server.Close()
				if err := <-served; err != nil {
					t.Errorf("serve receiver: %v", err)
				}
			}()

			port := server.Addr().(*net.TCPAddr).Port
			cmd := exec.CommandContext(ctx, binary, "-target", "127.0.0.1", "-port", strconv.Itoa(port),
				"-creds", filepath.Join(t.TempDir(), "creds.json"), "-test", "-fps", "15",
				"-bitrate", "800", "-resolution", "320x192", "-video-codec", "auto")
			cmd.Env = append(os.Environ(), "DOUBLETAKE_CODE=")
			if runtime.GOOS == "windows" {
				// Keep the compiler and any optional development DLLs off PATH.
				cmd.Env = append(cmd.Env, "PATH="+filepath.Join(os.Getenv("SystemRoot"), "System32"))
			}
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			var exitErr error
			go func() { exitErr = cmd.Wait(); close(done) }()
			defer func() {
				cancel()
				<-done
				if t.Failed() {
					t.Logf("sender output:\n%s", output.String())
				}
			}()

			ticker := time.NewTicker(50 * time.Millisecond)
			defer ticker.Stop()
			var first receiverMediaStats
			for {
				select {
				case <-done:
					t.Fatalf("sender exited before streaming completed (%v), stats %+v", exitErr, server.mediaStats())
				case <-ticker.C:
				}
				m := server.mediaStats()
				if m.VideoMalformed+m.VideoCryptoErrors+m.EventErrors+m.TimingErrors != 0 {
					t.Fatalf("receiver errors: %+v", m)
				}
				if m.VideoKeyFrames == 0 || m.VideoCodecFrames == 0 || m.AudioRTPPackets == 0 {
					continue
				}
				if first.AudioRTPPackets == 0 {
					first = m
				}
				if m.VideoDecrypted >= first.VideoDecrypted+8 && m.AudioRTPPackets >= first.AudioRTPPackets+16 &&
					m.TimingReplies > 0 && (profile != ReceiverProfileModern || m.EventResponses > 0) {
					if m.VideoWidth != 320 || m.VideoHeight != 192 {
						t.Fatalf("unexpected canvas %dx%d", m.VideoWidth, m.VideoHeight)
					}
					t.Logf("%d decrypted video frames, %d audio RTP packets, %d timing replies, %d event replies",
						m.VideoDecrypted, m.AudioRTPPackets, m.TimingReplies, m.EventResponses)
					break
				}
			}

			// Dropping the receiver must also stop the capture process.
			if err := server.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
				if exitErr != nil {
					t.Fatalf("sender failed on disconnect: %v", exitErr)
				}
			case <-time.After(8 * time.Second):
				t.Fatal("sender did not exit after receiver disconnect")
			}
		})
	}
}
