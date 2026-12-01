import { describe, expect, it, beforeEach } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from '../src/app/App';
import { catalog } from './catalog-data';

const at = (hash: string) => { window.location.hash = hash; return render(<App catalog={catalog} />); };

beforeEach(() => {
  window.localStorage.clear();
  // jsdom has no ResizeObserver / scrollTo
  (globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} };
  window.scrollTo = () => {};
});

describe('routing and pages', () => {
  it('Overview: masthead, search, four domain cards', () => {
    at('#/');
    expect(screen.getByPlaceholderText('Search tools, tasks, or issues...')).toBeInTheDocument();
    for (const d of ['Endpoint Systems', 'Core Infrastructure', 'Cloud Services', 'Security Operations']) {
      expect(screen.getByRole('heading', { name: d })).toBeInTheDocument();
    }
  });

  it('navigation shows only implemented sections', () => {
    at('#/');
    const nav = screen.getAllByRole('navigation', { name: 'Main' })[0];
    const links = within(nav).getAllByRole('link').map((a) => a.textContent?.replace(/\d+$/, '').trim());
    expect(links).toEqual(expect.arrayContaining(['Overview', 'Tool Library', 'Command Builder', 'Results Analyzer']));
    expect(within(nav).queryByText(/Favorites|History|Documentation|Changelog/)).toBeNull();
  });

  it('Tool Library lists all tools and filters by search', async () => {
    at('#/tools');
    expect(screen.getByText('30 tools')).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText('Search tools'), 'kerberos');
    expect(screen.getByText(/^1 tool/)).toBeInTheDocument();
  });

  it('a domain page shows its tools only', () => {
    at('#/domains/cloud-services');
    expect(screen.getByRole('heading', { level: 1, name: 'Cloud Services' })).toBeInTheDocument();
    expect(screen.getByText('4 tools')).toBeInTheDocument();
  });

  it('tool page shows details with their source', () => {
    at('#/tools/B5');
    expect(screen.getByRole('heading', { level: 1, name: /Disk space report/ })).toBeInTheDocument();
    expect(screen.getAllByText('· script header').length).toBeGreaterThan(0);
    expect(screen.getByRole('link', { name: /Build command/ })).toHaveAttribute('href', expect.stringContaining('/builder/B5'));
  });

  it('change tools carry a warning', () => {
    at('#/tools/D2');
    expect(screen.getAllByRole('note').some((n) => /changes the computer/i.test(n.textContent ?? ''))).toBe(true);
  });

  it('shows approval separately and never as production-ready without an approval', () => {
    at('#/tools/B1');
    expect(screen.getAllByRole('note').some((n) => /Not approved for production customer environments/.test(n.textContent ?? ''))).toBe(true);
    expect(screen.getAllByText('Not approved for production').length).toBeGreaterThan(0);
    expect(screen.queryByText('Production approved')).toBeNull();
    expect(screen.getByText(/Status on/)).toBeInTheDocument();
  });

  it('the builder states the approval for its execution context', async () => {
    at('#/builder/B1?platform=Windows');
    await screen.findByLabelText('Generated command');
    expect(screen.getByLabelText('Operational approval')).toHaveTextContent(/Interactive, administrator: not approved/);
  });

  it('Command Builder renders a live command and updates it', async () => {
    at('#/builder/B5?platform=Windows');
    const cmd = await screen.findByLabelText('Generated command');
    expect(cmd).toHaveTextContent('Get-DiskSpaceReport.ps1');
    await userEvent.type(screen.getByLabelText(/-ScanSeconds/), '700');
    expect(cmd).toHaveTextContent(/Fix the options/);
  });

  it('the Delivery tab lists every method with its status', () => {
    at('#/tools/Bundle/delivery');
    expect(screen.getByText('Download package with dependencies')).toBeInTheDocument();
    expect(screen.getByText('Paste the script text into a shell')).toBeInTheDocument();
    expect(screen.getAllByText('Not supported').length).toBeGreaterThanOrEqual(2);
  });

  it('the builder lists held-back forms with the reason instead of offering them', async () => {
    at('#/builder/B5?platform=Windows');
    await screen.findByLabelText('Generated command');
    expect(screen.getByText('Not offered for this script')).toBeInTheDocument();
    expect(screen.getByText(/Self-extracting block \(PowerShell\)/)).toBeInTheDocument();
    expect(screen.getByRole('combobox')).not.toHaveTextContent(/Self-extracting/);
  });

  it('validation shows outcomes, never a bare pass for simulated runs', () => {
    at('#/tools/C5/validation');
    expect(screen.getAllByText('Simulated only').length).toBeGreaterThan(0);
    expect(screen.queryByText(/^Passed$/)).toBeNull();
  });

  it('unknown routes and tools say so', () => {
    at('#/tools/NOPE');
    expect(screen.getByText(/No tool with the ID "NOPE"/)).toBeInTheDocument();
  });

  it('Results Analyzer: synthetic samples load, are labelled, and hostile text stays text', async () => {
    const { container } = at('#/analyzer');
    expect(screen.getByText(/Files stay in this browser tab/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /Load synthetic samples/ }));
    expect(screen.getByText(/Synthetic samples: invented data/)).toBeInTheDocument();
    expect(screen.getAllByText('Invalid').length).toBeGreaterThan(0);
    expect(screen.getByText('Legacy 1.0')).toBeInTheDocument();
    expect(screen.getAllByText('Unreadable')).toHaveLength(2);
    expect(screen.getAllByText(/Pending restart/).length).toBeGreaterThan(0);
    // the hostile sample's markup is shown as text, never turned into elements
    expect(screen.getAllByText("<script>alert('x')</script>").length).toBeGreaterThan(0);
    expect(container.querySelector('main script, main img, main iframe')).toBeNull();
    expect(container.querySelector('a[href^="javascript:"]')).toBeNull();
  });

  it('Results Analyzer: summary, partial marker, severity groups, related tools and before/after', async () => {
    at('#/analyzer');
    await userEvent.click(screen.getByRole('button', { name: /Load synthetic samples/ }));
    expect(screen.getByRole('heading', { name: 'Summary' })).toBeInTheDocument();
    expect(screen.getByText('Need attention')).toBeInTheDocument();
    expect(screen.getAllByText('Partial')).toHaveLength(2); // b3 (not run) and b4 (invalid, findings read)
    await userEvent.click(screen.getByRole('button', { name: 'By severity' }));
    expect(screen.getByRole('columnheader', { name: /^High \d+$/ })).toBeInTheDocument();
    // the only comparable pair: B1 on LT-CONTOSO-022
    expect(screen.getByText(/1 of 4 check\(s\) differ in status/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /b1-windows-attention\.json/ }));
    expect(screen.getByRole('link', { name: /Run it again/ })).toHaveAttribute('href', '#/builder/B1');
    expect(screen.getAllByText('Raw file (text)').length).toBeGreaterThan(0);
  });
});

