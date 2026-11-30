package keys

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// This inventory spans packages: new sealing entry points must be reviewed for
// tenant selection, unchanged AAD, rotation coverage and export redaction.
func TestSealingInventory(t *testing.T) {
	root := "../.."
	var got []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == ".superpowers" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, e := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if e != nil {
			return e
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			found := false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := ""
				switch x := c.Fun.(type) {
				case *ast.Ident:
					name = x.Name
				case *ast.SelectorExpr:
					name = x.Sel.Name
				}
				if name == "Wrap" || name == "seal" || name == "sealVersion" || name == "sealTenant" || strings.HasPrefix(name, "Seal") {
					found = true
				}
				return true
			})
			if found {
				rel, _ := filepath.Rel(root, path)
				name := fn.Name.Name
				if fn.Recv != nil {
					switch x := fn.Recv.List[0].Type.(type) {
					case *ast.StarExpr:
						if id, ok := x.X.(*ast.Ident); ok {
							name = id.Name + "." + name
						}
					case *ast.Ident:
						name = x.Name + "." + name
					}
				}
				got = append(got, rel+":"+name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want, err := os.ReadFile("sealing_inventory.txt")
	if err != nil {
		t.Fatal(err)
	}
	actual := strings.Join(got, "\n") + "\n"
	if actual != string(want) {
		t.Fatalf("sealing inventory changed; review and register each path:\n%s", actual)
	}
}
