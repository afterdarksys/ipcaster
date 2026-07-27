package plugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.starlark.net/starlark"
	"ipcaster/internal/output"
)

// Run executes each .star script in pluginDir. Every script must expose an
// analyze(result_json) function. It may return a string, a list/tuple of
// strings, or None. All scripts are run so one faulty plugin does not mask
// findings from another; any failures are returned together to the caller.
func Run(pluginDir string, res *output.Result) error {
	if pluginDir == "" {
		return nil
	}
	if res == nil {
		return errors.New("plugin result cannot be nil")
	}
	info, err := os.Stat(pluginDir)
	if err != nil {
		return fmt.Errorf("read plugin directory %q: %w", pluginDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("plugin path %q is not a directory", pluginDir)
	}

	files, err := filepath.Glob(filepath.Join(pluginDir, "*.star"))
	if err != nil {
		return fmt.Errorf("find plugins in %q: %w", pluginDir, err)
	}
	if len(files) == 0 {
		return nil
	}

	resultBytes, err := json.Marshal(res)
	if err != nil {
		return fmt.Errorf("encode result for plugins: %w", err)
	}
	resultStr := string(resultBytes)

	var failures []error
	for _, file := range files {
		if err := executePlugin(file, resultStr, res); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func executePlugin(filename string, resultJSON string, res *output.Result) error {
	thread := &starlark.Thread{Name: filename}

	globals, err := starlark.ExecFile(thread, filename, nil, nil)
	if err != nil {
		return fmt.Errorf("load plugin %s: %w", filepath.Base(filename), err)
	}

	analyzeVal, ok := globals["analyze"]
	if !ok {
		return fmt.Errorf("plugin %s does not define analyze(result_json)", filepath.Base(filename))
	}

	analyzeFunc, ok := analyzeVal.(starlark.Callable)
	if !ok {
		return fmt.Errorf("plugin %s has a non-callable analyze", filepath.Base(filename))
	}

	args := starlark.Tuple{starlark.String(resultJSON)}
	v, err := starlark.Call(thread, analyzeFunc, args, nil)
	if err != nil {
		return fmt.Errorf("run plugin %s: %w", filepath.Base(filename), err)
	}

	findings, err := findingsFromValue(v)
	if err != nil {
		return fmt.Errorf("plugin %s: %w", filepath.Base(filename), err)
	}
	name := filepath.Base(filename)
	for _, finding := range findings {
		res.PluginFindings = append(res.PluginFindings, fmt.Sprintf("[%s] %s", name, finding))
	}
	return nil
}

func findingsFromValue(value starlark.Value) ([]string, error) {
	if value == starlark.None {
		return nil, nil
	}
	if s, ok := value.(starlark.String); ok {
		return nonEmptyFindings([]string{s.GoString()})
	}
	switch value.(type) {
	case *starlark.List, starlark.Tuple:
	default:
		return nil, fmt.Errorf("analyze must return a string, list/tuple of strings, or None; got %s", value.Type())
	}
	iterable := value.(starlark.Iterable)

	iter := iterable.Iterate()
	defer iter.Done()
	var item starlark.Value
	var findings []string
	for iter.Next(&item) {
		s, ok := item.(starlark.String)
		if !ok {
			return nil, fmt.Errorf("analyze returned %s containing %s; findings must be strings", value.Type(), item.Type())
		}
		findings = append(findings, s.GoString())
	}
	return nonEmptyFindings(findings)
}

func nonEmptyFindings(findings []string) ([]string, error) {
	for _, finding := range findings {
		if strings.TrimSpace(finding) == "" {
			return nil, errors.New("plugin findings cannot be empty")
		}
	}
	return findings, nil
}
