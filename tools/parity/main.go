package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func main() {
	specPath := flag.String("openapi", "api/openapi/openapi.yaml", "OpenAPI 3.1 document")
	catalogPath := flag.String("catalog", "test/contract/testdata/catalog.json", "independent surface catalog")
	snapshot := flag.Bool("snapshot", false, "emit the OpenAPI surface catalog as JSON")
	flag.Parse()
	if err := run(*specPath, *catalogPath, *snapshot); err != nil {
		log.Fatal(err)
	}
}

func run(specPath, catalogPath string, snapshot bool) error {
	specFile, err := openInput(specPath)
	if err != nil {
		return err
	}
	defer func() { _ = specFile.Close() }()
	spec, err := ReadOpenAPI(specFile)
	if err != nil {
		return err
	}
	if snapshot {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(spec)
	}
	catalogFile, err := openInput(catalogPath)
	if err != nil {
		return err
	}
	defer func() { _ = catalogFile.Close() }()
	catalog, err := ReadCatalog(catalogFile)
	if err != nil {
		return err
	}
	if err := Compare(spec, catalog); err != nil {
		return err
	}
	fmt.Printf("OpenAPI·CLI·MCP 패리티 검사 통과 (%d개 작업)\n", len(spec))
	return nil
}

func openInput(path string) (*os.File, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.Open(filepath.Base(path))
}
