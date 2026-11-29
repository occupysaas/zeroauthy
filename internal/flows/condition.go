package flows

import (
	"reflect"
	"strings"
)

// Condition evaluates a BOOLEAN_CONDITION `if` or a form ROUTER rule
// `condition`. Auth0 does not publish the stored shape (FF-9), so zeroauthy
// accepts (LR38b-7):
//
//   - a boolean, or a string expression whose value is tested for truth;
//   - {"operator": "AND"|"OR", "operands": [condition, …]};
//   - {"operator": OP, "operands": [value, comparison?]}, with OP one of the
//     dashboard's router operators: GREATER_THAN, GREATER_OR_EQUAL,
//     LESS_THAN, LESS_OR_EQUAL, EQUAL, NOT_EQUAL, INCLUDES, NOT_INCLUDES,
//     STARTS_WITH, ENDS_WITH (two operands) and EXISTS, NOT_EXISTS, IS_NULL,
//     IS_NOT_NULL, HAS_NOT_VALUE, IS_TRUE, IS_FALSE (one).
//
// Operands are resolved as expressions. Anything else fails closed.
func (s *Scope) Condition(c any) (bool, error) {
	return s.condition(c, 0)
}

var unaryOps = map[string]bool{"EXISTS": true, "NOT_EXISTS": true, "IS_NULL": true, "IS_NOT_NULL": true, "HAS_NOT_VALUE": true, "IS_TRUE": true, "IS_FALSE": true}
var binaryOps = map[string]bool{"GREATER_THAN": true, "GREATER_OR_EQUAL": true, "LESS_THAN": true, "LESS_OR_EQUAL": true, "EQUAL": true, "NOT_EQUAL": true,
	"INCLUDES": true, "NOT_INCLUDES": true, "STARTS_WITH": true, "ENDS_WITH": true}

func (s *Scope) condition(c any, depth int) (bool, error) {
	if depth > maxDepth {
		return false, exprErr("condition nested too deeply")
	}
	switch t := c.(type) {
	case bool:
		return t, nil
	case string:
		v, err := s.Eval(t)
		return truthy(v), err
	case map[string]any:
		op, _ := t["operator"].(string)
		operands, _ := t["operands"].([]any)
		switch {
		case op == "AND" || op == "OR":
			if len(operands) == 0 {
				return false, exprErr("%s needs operands", op)
			}
			for _, o := range operands {
				r, err := s.condition(o, depth+1)
				if err != nil {
					return false, err
				}
				if op == "AND" && !r {
					return false, nil
				}
				if op == "OR" && r {
					return true, nil
				}
			}
			return op == "AND", nil
		case unaryOps[op] && len(operands) == 1, binaryOps[op] && len(operands) == 2:
			vals := make([]any, len(operands))
			for i, o := range operands {
				v, err := s.Eval(o)
				if err != nil {
					return false, err
				}
				vals[i] = v
			}
			return compare(op, vals), nil
		}
		return false, exprErr("unsupported condition operator %q", op)
	}
	return false, exprErr("unsupported condition")
}

func compare(op string, v []any) bool {
	a := v[0]
	switch op {
	case "EXISTS", "IS_NOT_NULL":
		return a != nil
	case "NOT_EXISTS", "IS_NULL":
		return a == nil
	case "HAS_NOT_VALUE":
		switch t := a.(type) {
		case nil:
			return true
		case string:
			return t == ""
		case []any:
			return len(t) == 0
		case map[string]any:
			return len(t) == 0
		}
		return false
	case "IS_TRUE":
		return truthy(a)
	case "IS_FALSE":
		return !truthy(a)
	}
	b := v[1]
	switch op {
	case "EQUAL":
		return looseEqual(a, b)
	case "NOT_EQUAL":
		return !looseEqual(a, b)
	case "INCLUDES", "NOT_INCLUDES":
		in := false
		if list, ok := a.([]any); ok {
			for _, x := range list {
				in = in || looseEqual(x, b)
			}
		} else if a != nil {
			in = strings.Contains(toString(a), toString(b))
		}
		return in == (op == "INCLUDES")
	case "STARTS_WITH":
		return a != nil && strings.HasPrefix(toString(a), toString(b))
	case "ENDS_WITH":
		return a != nil && strings.HasSuffix(toString(a), toString(b))
	}
	x, okA := toNumber(a)
	y, okB := toNumber(b)
	cmp := 0
	if okA && okB && a != nil && b != nil {
		switch {
		case x < y:
			cmp = -1
		case x > y:
			cmp = 1
		}
	} else {
		cmp = strings.Compare(toString(a), toString(b))
	}
	switch op {
	case "GREATER_THAN":
		return cmp > 0
	case "GREATER_OR_EQUAL":
		return cmp >= 0
	case "LESS_THAN":
		return cmp < 0
	case "LESS_OR_EQUAL":
		return cmp <= 0
	}
	return false
}

// looseEqual compares numbers numerically and booleans by truth when one
// side is that type; otherwise values must be equal (strings, JSON).
func looseEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	_, an := a.(float64)
	_, bn := b.(float64)
	if an || bn {
		x, ok1 := toNumber(a)
		y, ok2 := toNumber(b)
		return ok1 && ok2 && x == y
	}
	_, ab := a.(bool)
	_, bb := b.(bool)
	if ab || bb {
		return truthy(a) == truthy(b) && (ab == bb || toString(a) == toString(b))
	}
	if as, ok := a.(string); ok {
		return as == toString(b)
	}
	return reflect.DeepEqual(a, b)
}
