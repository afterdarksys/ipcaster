package plugin

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"go.starlark.net/starlark"
	"ipcaster/internal/output"
)

// Run executes all .star scripts in the plugin directory
func Run(pluginDir string, res *output.Result) {
	if pluginDir == "" {
		return
	}

	files, err := filepath.Glob(filepath.Join(pluginDir, "*.star"))
	if err != nil || len(files) == 0 {
		return
	}

	resultBytes, _ := json.Marshal(res)
	resultStr := string(resultBytes)

	for _, file := range files {
		executePlugin(file, resultStr, res)
	}
}

func executePlugin(filename string, resultJSON string, res *output.Result) {
	thread := &starlark.Thread{Name: filename}

	globals, err := starlark.ExecFile(thread, filename, nil, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Plugin Load Error [%s]: %v\n", filename, err)
		return
	}

	analyzeVal, ok := globals["analyze"]
	if !ok {
		return // No analyze function
	}

	analyzeFunc, ok := analyzeVal.(starlark.Callable)
	if !ok {
		return
	}

	args := starlark.Tuple{starlark.String(resultJSON)}
	v, err := starlark.Call(thread, analyzeFunc, args, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Plugin Exec Error [%s]: %v\n", filename, err)
		return
	}

	// Try extracting returned message or list of messages
	switch v := v.(type) {
	case starlark.String:
		if v.GoString() != "" {
			res.PluginFindings = append(res.PluginFindings, fmt.Sprintf("[%s] %s", filepath.Base(filename), v.GoString()))
		}
	}
}
