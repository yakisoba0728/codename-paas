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
	blueprintPath := flag.String("blueprint", "", "implementation blueprint with the REST operation table")
	architecturePath := flag.String("architecture", "test/contract/testdata/architecture-a9.1.md", "A.9.1 operation table")
	prdPath := flag.String("prd", "test/contract/testdata/prd-feature-ids.txt", "PRD feature IDs")
	snapshot := flag.Bool("snapshot", false, "emit the OpenAPI surface catalog as JSON")
	flag.Parse()
	if err := run(*specPath, *catalogPath, *blueprintPath, *architecturePath, *prdPath, *snapshot); err != nil {
		log.Fatal(err)
	}
}

func run(specPath, catalogPath, blueprintPath, architecturePath, prdPath string, snapshot bool) error {
	specFile, err := openInput(specPath)
	if err != nil {
		return err
	}
	defer func() { _ = specFile.Close() }()
	spec, err := ReadOpenAPI(specFile)
	if err != nil {
		return err
	}
	if blueprintPath != "" {
		if err := validateBlueprint(spec, blueprintPath); err != nil {
			return err
		}
	}
	if snapshot {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(spec)
	}
	remainingPath := blueprintPath
	if remainingPath == "" {
		remainingPath = "test/contract/testdata/remaining-contracts.md"
	}
	if err := validateArchitecture(spec, architecturePath, prdPath, remainingPath); err != nil {
		return err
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

func validateBlueprint(catalog Catalog, path string) error {
	file, err := openInput(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return checkBlueprint(catalog, file)
}

func validateArchitecture(catalog Catalog, architecturePath, prdPath, remainingPath string) error {
	architecture, err := openInput(architecturePath)
	if err != nil {
		return err
	}
	defer func() { _ = architecture.Close() }()
	prd, err := openInput(prdPath)
	if err != nil {
		return err
	}
	defer func() { _ = prd.Close() }()
	remaining, err := openInput(remainingPath)
	if err != nil {
		return err
	}
	defer func() { _ = remaining.Close() }()
	return checkArchitecture(catalog, architecture, prd, remaining)
}
