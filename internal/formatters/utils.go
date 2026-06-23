package formatters

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func writeToFile(content, filename string) error {
	dir := filepath.Dir(filename)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	if err := os.WriteFile(filename, []byte(content), 0644); err != nil {
		return fmt.Errorf("failed to write output file: %w", err)
	}
	return nil
}

func GetProjectRoot() (string, error) {
	workspace := os.Getenv("GITHUB_WORKSPACE")
	if workspace != "" {
		return workspace, nil
	}

	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}

	for {
		gitDir := filepath.Join(wd, ".git")
		if _, err := os.Stat(gitDir); err == nil {
			return wd, nil
		}

		if wd == "/" {
			break
		}

		wd = filepath.Dir(wd)
	}

	return "", fmt.Errorf("could not find project root")
}

func GetRelativePath(absPath, basePath string) (string, error) {
	relPath, err := filepath.Rel(basePath, absPath)
	if err != nil {
		return "", err
	}
	return relPath, nil
}

func GetCodeSnippetWithContext(filePath string, startLine, endLine, contextLines int) (string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	var lines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}

	if err := scanner.Err(); err != nil {
		return "", err
	}

	start := startLine - 1 - contextLines
	if start < 0 {
		start = 0
	}

	end := endLine - 1 + contextLines
	if end >= len(lines) {
		end = len(lines) - 1
	}

	return strings.Join(lines[start:end+1], "\n"), nil
}