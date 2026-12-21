package main

import (
	"embed"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
)

//go:embed Hiro.py
//go:embed all:hiro
var embeddedPythonFS embed.FS

func ensureEmbeddedRuntime(appCfg *AppConfig, cfgPath string) error {
	wPath := strings.TrimSpace(appCfg.Wrapper.Path)
	if wPath == "" {
		wPath = "./Hiro.py"
	}
	if !filepath.IsAbs(wPath) {
		if _, err := os.Stat(wPath); err != nil {
			cfgDir := filepath.Dir(cfgPath)
			if cfgDir != "" && cfgDir != "." {
				wPath = filepath.Join(cfgDir, wPath)
			}
		}
	}
	absScript, err := filepath.Abs(wPath)
	if err != nil {
		absScript = wPath
	}
	appCfg.Wrapper.Path = absScript

	if !strings.EqualFold(filepath.Base(absScript), "Hiro.py") {
		return nil
	}

	runtimeDir := filepath.Dir(absScript)
	if _, err := os.Stat(absScript); errors.Is(err, os.ErrNotExist) {
		data, readErr := embeddedPythonFS.ReadFile("Hiro.py")
		if readErr != nil {
			return readErr
		}
		if mkErr := os.MkdirAll(runtimeDir, 0755); mkErr != nil {
			return mkErr
		}
		if writeErr := os.WriteFile(absScript, data, 0644); writeErr != nil {
			return writeErr
		}
		log.Printf("extracted embedded Hiro.py: %s", absScript)
	} else if err != nil {
		return err
	}

	hiroDir := filepath.Join(runtimeDir, "hiro")
	if _, err := os.Stat(hiroDir); errors.Is(err, os.ErrNotExist) {
		err = fs.WalkDir(embeddedPythonFS, "hiro", func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			name := d.Name()
			if d.IsDir() {
				if name == "__pycache__" || name == ".git" {
					return fs.SkipDir
				}
				return os.MkdirAll(filepath.Join(runtimeDir, filepath.FromSlash(p)), 0755)
			}
			if name == ".DS_Store" || strings.HasSuffix(name, ".pyc") || strings.HasSuffix(name, ".pyo") {
				return nil
			}
			data, readErr := embeddedPythonFS.ReadFile(p)
			if readErr != nil {
				return readErr
			}
			dst := filepath.Join(runtimeDir, filepath.FromSlash(p))
			if mkErr := os.MkdirAll(filepath.Dir(dst), 0755); mkErr != nil {
				return mkErr
			}
			return os.WriteFile(dst, data, 0644)
		})
		if err != nil {
			return err
		}
		log.Printf("extracted embedded hiro runtime: %s", hiroDir)
	} else if err != nil {
		return err
	}
	return nil
}