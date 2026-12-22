package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/hnrobert/lumgr/internal/logger"
	"github.com/hnrobert/lumgr/internal/server"
)

func main() {
	dataDir := "/lumgr_data"
	// Ensure data directory exists
	if err := os.MkdirAll(dataDir, 0777); err != nil {
		log.Printf("Failed to create data dir: %v", err)
	}

	// 2. Initialize Logger
	if err := logger.Init(dataDir); err != nil {
		log.Fatalf("Failed to init logger: %v", err)
	}
	defer func() {
		logger.Info("lumgr shutting down")
		logger.Close()
	}()

	// 3. Permission Fix (World Writable)
	if err := makeDataDirWritable(dataDir); err != nil {
		logger.Error("Failed to recursive chmod data dir: %v", err)
	}

	addr := os.Getenv("LUMGR_LISTEN")
	if addr == "" {
		addr = ":14392"
	}

	srv := server.New(server.Config{
		ListenAddr: addr,
	})

	logger.Info("lumgr listening on %s", addr)

	if err := srv.ListenAndServe(); err != nil {
		logger.Error("Server shutdown: %v", err)
		os.Exit(1)
	}
}

// makeDataDirWritable makes the data directory and its contents writable by
// all users so the host user can access and edit them. Files we create may
// have a restrictive umask, so modes are forced to 0777 (dirs) / 0666 (files).
func makeDataDirWritable(dataDir string) error {
	// New files may have a restrictive umask, so the modes are forced.
	if err := os.Chmod(dataDir, 0777); err != nil {
		return err
	}

	return filepath.Walk(dataDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		// Passkey profiles hold the password-login switch and must stay
		// root-only, so they are exempt from the world-writable fix.
		if info.IsDir() && path == filepath.Join(dataDir, "passkeys") {
			return filepath.SkipDir
		}
		mode := os.FileMode(0666)
		if info.IsDir() {
			mode = 0777
		}
		return os.Chmod(path, mode)
	})
}
