// SAGE - Secure Agent Guarantee Engine
// Copyright (C) 2025 SAGE-X-project
//
// This file is part of SAGE.
//
// SAGE is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// SAGE is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with SAGE. If not, see <https://www.gnu.org/licenses/>.

package main

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runCLI runs sage-crypto with args and returns what it wrote to stdout.
func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	for _, name := range []string{"type", "format", "output", "stdout-private", "storage-dir", "key-id"} {
		f := generateCmd.Flags().Lookup(name)
		require.NotNil(t, f, name)
		require.NoError(t, f.Value.Set(f.DefValue))
		f.Changed = false
	}
	rootCmd.SetArgs(args)
	rootCmd.SetErr(io.Discard)

	out, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	require.NoError(t, err)
	stdout := os.Stdout
	os.Stdout = out
	defer func() { os.Stdout = stdout }()
	runErr := rootCmd.Execute()
	require.NoError(t, out.Close())
	text, err := os.ReadFile(out.Name())
	require.NoError(t, err)
	return string(text), runErr
}

func holdsPrivateKey(text string) bool {
	return strings.Contains(text, "private_key") || strings.Contains(text, "PRIVATE KEY") || strings.Contains(text, `"d"`)
}

func TestGenerateKeepsPrivateKeyOffStdout(t *testing.T) {
	for _, keyType := range []string{"ed25519", "secp256k1"} {
		for _, format := range []string{"jwk", "pem"} {
			t.Run(keyType+" "+format, func(t *testing.T) {
				args := []string{"generate", "--type", keyType, "--format", format}

				text, err := runCLI(t, args...)
				require.ErrorIs(t, err, errPrivateToStdout)
				assert.Empty(t, text)

				file := filepath.Join(t.TempDir(), "key")
				text, err = runCLI(t, append(args, "--output", file)...)
				require.NoError(t, err)
				assert.False(t, holdsPrivateKey(text), text)
				written, err := os.ReadFile(file)
				require.NoError(t, err)
				assert.True(t, holdsPrivateKey(string(written)))

				text, err = runCLI(t, append(args, "--stdout-private")...)
				require.NoError(t, err)
				assert.True(t, holdsPrivateKey(text))
			})
		}
	}

	text, err := runCLI(t, "generate")
	require.ErrorIs(t, err, errPrivateToStdout)
	assert.Empty(t, text)

	text, err = runCLI(t, "generate", "--format", "storage", "--storage-dir", t.TempDir(), "--key-id", "k")
	require.NoError(t, err)
	assert.Contains(t, text, "successfully stored")
	assert.False(t, holdsPrivateKey(text), text)
}

// TestGenerateKeepsWhatIsThere: a new key never goes into a file that exists,
// nor to where a link points.
func TestGenerateKeepsWhatIsThere(t *testing.T) {
	for _, format := range []string{"jwk", "pem", "storage"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "k.key")
			args := []string{"generate", "--format", format, "--output", path}
			if format == "storage" {
				args = []string{"generate", "--format", format, "--storage-dir", dir, "--key-id", "k"}
			}
			refused := func() {
				t.Helper()
				text, err := runCLI(t, args...)
				require.ErrorContains(t, err, path+" already exists")
				assert.Empty(t, text)
			}

			require.NoError(t, os.WriteFile(path, []byte("old key"), 0o644))
			refused()
			old, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "old key", string(old))

			require.NoError(t, os.Remove(path))
			target := filepath.Join(dir, "target")
			require.NoError(t, os.Symlink(target, path))
			refused()
			assert.NoFileExists(t, target)

			require.NoError(t, os.Remove(path))
			_, err = runCLI(t, args...)
			require.NoError(t, err)
			if runtime.GOOS != "windows" {
				info, err := os.Lstat(path)
				require.NoError(t, err)
				assert.Equal(t, os.FileMode(0o600), info.Mode())
			}
			refused()
		})
	}
}

func TestGenerateOutputAndStdoutPrivateExclude(t *testing.T) {
	file := filepath.Join(t.TempDir(), "key")
	text, err := runCLI(t, "generate", "--output", file, "--stdout-private")
	require.Error(t, err)
	assert.False(t, holdsPrivateKey(text))
	assert.NoFileExists(t, file)
}
