package store

// PageRoles pages a name-filtered list ordered by role ID.
func PageRoles(items []Role, p RBACPage) (RBACResult[Role], error) {
	result := RBACResult[Role]{Items: []Role{}, Total: len(items)}
	if p.Page < 0 || p.PerPage < 0 || p.PerPage > 100 || p.Take < 0 || p.Take > 100 {
		return result, ErrInvalid
	}
	if p.Take > 0 || p.From != "" {
		if p.Take == 0 {
			p.Take = 50
		}
		for _, it := range items {
			if it.ID > p.From {
				if len(result.Items) == p.Take {
					result.Next = result.Items[len(result.Items)-1].ID
					break
				}
				result.Items = append(result.Items, it)
			}
		}
		return result, nil
	}
	if p.PerPage == 0 {
		p.PerPage = 50
	}
	start := len(items)
	if p.Page <= len(items)/p.PerPage {
		start = p.Page * p.PerPage
	}
	result.Items = append(result.Items, items[start:start+min(p.PerPage, len(items)-start)]...)
	return result, nil
}
