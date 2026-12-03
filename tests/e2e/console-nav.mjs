// console-nav.mjs: sidebar navigation for console E2E specs. Section groups
// start collapsed, so a link is shown by expanding its group first.
export async function openSection(page, name, options = {}) {
  const nav = page.getByRole('navigation', { name: 'Sections' });
  const link = nav.getByRole('link', { name, ...options });
  if (!(await link.isVisible())) {
    // Role queries skip hidden elements, so find the collapsed group's link
    // with includeHidden; `has` searches inside each item, so it starts from
    // the link, not from the sidebar.
    const hidden = page.getByRole('link', { name, ...options, includeHidden: true });
    await nav.locator('li', { has: hidden }).locator('h2 button').first().click();
  }
  await link.click();
}
