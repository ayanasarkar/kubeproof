package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"
)

// SARIF 2.1.0, the format GitHub code scanning reads, so findings show up in a repo's Security tab.
// Like every other output, it never contains the credential, only a short prefix of its fingerprint.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ShortDescription sarifText         `json:"shortDescription"`
	FullDescription  sarifText         `json:"fullDescription"`
	Help             sarifText         `json:"help"`
	Properties       map[string]any    `json:"properties"`
	DefaultConfig    map[string]string `json:"defaultConfiguration"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI       string `json:"uri"`
			URIBaseID string `json:"uriBaseId"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

const scannerVersion = "0.2.0"

var sarifRules = []struct{ id, name, what string }{
	{"sa_token", "KubernetesServiceAccountToken", "A Kubernetes service account token"},
	{"eks_token", "AmazonEKSToken", "An Amazon EKS authentication token"},
	{"kubeconfig", "KubeconfigWithCredentials", "A kubeconfig with credentials"},
}

const sarifHelp = "Deleting the file or rewriting history does not kill a leaked credential: anyone who copied it can " +
	"still use it. Revoke it at the cluster (delete what it is bound to, or replace the CA for a client " +
	"certificate), then confirm it no longer works. KubeProof can do both without anyone using the credential: " +
	"https://github.com/ayanasarkar/kubeproof"

// sarifURI makes a finding's path relative to where the scan ran (the repository root in CI), so
// GitHub can link to the line. root is the folder that was scanned, as given on the command line.
func sarifURI(root, file string) string {
	if filepath.IsAbs(root) || strings.HasPrefix(filepath.ToSlash(filepath.Clean(root)), "../") {
		return filepath.ToSlash(file)
	}
	return strings.TrimPrefix(path.Join(filepath.ToSlash(filepath.Clean(root)), filepath.ToSlash(file)), "./")
}

func writeSARIF(w io.Writer, found []Finding, root string) error {
	driver := sarifDriver{Name: "KubeProof", InformationURI: "https://github.com/ayanasarkar/kubeproof", Version: scannerVersion}
	for _, r := range sarifRules {
		driver.Rules = append(driver.Rules, sarifRule{
			ID: "kubeproof/" + r.id, Name: r.name,
			ShortDescription: sarifText{r.what + " is committed in this file."},
			FullDescription:  sarifText{r.what + " is committed in this file. It may still work against its cluster."},
			Help:             sarifText{sarifHelp},
			Properties:       map[string]any{"tags": []string{"security", "secret", "kubernetes"}, "security-severity": "9.0"},
			DefaultConfig:    map[string]string{"level": "error"},
		})
	}
	results := []sarifResult{}
	for _, f := range found {
		what := "A Kubernetes credential"
		for _, r := range sarifRules {
			if r.id == f.Type {
				what = r.what
			}
		}
		message := fmt.Sprintf("%s is committed here (fingerprint %s).", what, f.Fingerprint[:12])
		if f.Encoding != "" {
			message += " It was hidden in " + f.Encoding + "."
		}
		level := "error"
		if f.Expired {
			level, message = "warning", message+" It has expired, so Kubernetes refuses it, but it shows how credentials leak here."
		} else {
			message += " Revoke it at the cluster; removing the file does not kill it."
		}
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation.URI = sarifURI(root, f.File)
		loc.PhysicalLocation.ArtifactLocation.URIBaseID = "%SRCROOT%"
		loc.PhysicalLocation.Region.StartLine = max(f.Line, 1)
		results = append(results, sarifResult{
			RuleID: "kubeproof/" + f.Type, Level: level, Message: sarifText{message},
			Locations: []sarifLocation{loc},
			// A prefix is enough to tell findings apart across runs, and never enough to guess a secret.
			PartialFingerprints: map[string]string{"kubeproofFingerprint/v1": f.Fingerprint[:16]},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	})
}
