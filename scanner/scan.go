package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf16"
)

const maxFileSize = 1 << 20 // 1 MB

var skipDirs = map[string]bool{".git": true, "node_modules": true, "venv": true, ".venv": true, "__pycache__": true}

// decode handles UTF-16, which Windows PowerShell 5.1 writes by default.
func decode(data []byte) (string, bool) {
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		units := make([]uint16, (len(data)-2)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(data[2+2*i:])
		}
		return string(utf16.Decode(units)), true
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", false // binary file
	}
	return strings.TrimPrefix(string(data), "\ufeff"), true
}

// ignoreList holds path prefixes from a .kubeproofignore file, one per line,
// relative to the scanned folder, with / between folders. Lines starting with # are notes.
type ignoreList []string

func readIgnoreFile(path string) (ignoreList, error) {
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var list ignoreList
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		entry := strings.Trim(strings.TrimSpace(lines.Text()), "/")
		if entry != "" && !strings.HasPrefix(entry, "#") {
			list = append(list, entry)
		}
	}
	return list, lines.Err()
}

func (list ignoreList) matches(rel string) bool {
	for _, entry := range list {
		if rel == entry || strings.HasPrefix(rel, entry+"/") {
			return true
		}
	}
	return false
}

// scanDir returns the findings and the number of files it could not check.
// File paths in findings are relative to root, with / between folders.
func scanDir(root, ignoreName string) (found []Finding, skipped int, err error) {
	if _, err := os.Stat(root); err != nil {
		return nil, 0, err
	}
	var ignore ignoreList
	if ignoreName != "" {
		if ignore, err = readIgnoreFile(filepath.Join(root, ignoreName)); err != nil {
			return nil, 0, err
		}
	}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			skipped++
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if path != root && (skipDirs[entry.Name()] || ignore.matches(rel)) {
				return fs.SkipDir
			}
			return nil
		}
		if ignore.matches(rel) {
			return nil
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
			skipped++
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			skipped++
			return nil
		}
		if text, ok := decode(data); ok {
			if rel == "." {
				rel = filepath.Base(path) // root was a single file
			}
			found = append(found, scanText(rel, text)...)
		}
		return nil
	})
	return found, skipped, err
}

// clean stops untrusted text from sending control codes to the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}
