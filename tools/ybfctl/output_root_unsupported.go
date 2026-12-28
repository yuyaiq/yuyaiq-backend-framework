//go:build (!linux || android) && !windows

package main

import "os"

func safeOutputComponent(string) bool                              { return false }
func outputPath(string) (string, error)                            { return "", errUnsupportedRoot }
func openOutputChain(string) ([]*outputDir, error)                 { return nil, errUnsupportedRoot }
func checkOutputDir(*outputDir, bool, bool) error                  { return errUnsupportedRoot }
func openOutputChild(*outputDir, string, bool) (*outputDir, error) { return nil, errUnsupportedRoot }
func openOutputFile(*outputDir, string, bool) (*os.File, error)    { return nil, errUnsupportedRoot }
func checkOutputFile(*os.File, *outputDir) error                   { return errUnsupportedRoot }

func openOutputMarker(*outputDir, string, bool) (*os.File, error) { return nil, errUnsupportedRoot }
func commitOutputMarker(*outputFile) error                        { return errUnsupportedRoot }
func commitOutputMarkerAs(*outputFile, string) error              { return errUnsupportedRoot }
func removeOutputMarker(*outputFile) error                        { return errUnsupportedRoot }
