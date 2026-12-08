package lockfile

import (
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func parseTerraform(filename string, data []byte) ([]Item, []Warning, error) {
	file, diags := hclsyntax.ParseConfig(data, filename, hcl.InitialPos)
	if diags.HasErrors() {
		return nil, nil, invalid("%s", diags.Error())
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil, nil, invalid("unexpected HCL body")
	}
	var items []Item
	for _, blk := range body.Blocks {
		if blk.Type != "provider" {
			continue
		}
		if len(blk.Labels) != 1 {
			return nil, nil, invalid("provider block needs one label")
		}
		src := blk.Labels[0]
		name, err := terraformName(src)
		if err != nil {
			return nil, nil, err
		}
		attr, ok := blk.Body.Attributes["version"]
		if !ok {
			return nil, nil, invalid("provider %s has no version", src)
		}
		vv, d := attr.Expr.Value(nil)
		if d.HasErrors() || !vv.IsKnown() || vv.IsNull() || vv.Type() != cty.String || vv.AsString() == "" {
			return nil, nil, invalid("provider %s: version must be a string", src)
		}
		it := Item{Format: core.FormatTerraform, Package: name, Version: vv.AsString()}
		if h, ok := blk.Body.Attributes["hashes"]; ok {
			hv, d := h.Expr.Value(nil)
			if d.HasErrors() || hv.IsNull() || !hv.IsKnown() || (!hv.Type().IsTupleType() && !hv.Type().IsListType() && !hv.Type().IsSetType()) {
				return nil, nil, invalid("provider %s: hashes must be a list of strings", src)
			}
			for e := hv.ElementIterator(); e.Next(); {
				_, ev := e.Element()
				if ev.IsNull() || !ev.IsKnown() || ev.Type() != cty.String {
					return nil, nil, invalid("provider %s: hashes must be strings", src)
				}
				it.Hashes = append(it.Hashes, ev.AsString())
			}
			for _, h := range it.Hashes {
				if strings.HasPrefix(h, "h1:") {
					it.Integrity = h
					break
				}
			}
		}
		items = append(items, it)
	}
	return items, nil, nil
}

// terraformName drops the default registry host: "registry.terraform.io/hashicorp/aws" -> "hashicorp/aws".
func terraformName(source string) (string, error) {
	parts := strings.Split(source, "/")
	switch len(parts) {
	case 3:
		if parts[0] == defaultTFHost {
			parts = parts[1:]
		}
	case 2:
	default:
		return "", invalid("bad provider source %q", source)
	}
	for _, p := range parts {
		if p == "" {
			return "", invalid("bad provider source %q", source)
		}
	}
	return strings.ToLower(strings.Join(parts, "/")), nil
}
