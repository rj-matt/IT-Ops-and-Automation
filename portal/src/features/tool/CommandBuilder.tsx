import { useEffect, useMemo, useState, type KeyboardEvent } from 'react';
import { AlertTriangle, Ban, Info, Plus, ShieldAlert, Terminal, X } from 'lucide-react';
import type { Platform, ScriptParameter, ScriptVariant, Tool } from '../../types/catalog';
import { useSettings } from '../../app/settings';
import {
  CONTEXTS, buildCommand, contextsFor, dryRunOf, heldContexts, initialValues, isDryRunParam, isRequired, isRmmParam, parametersFor, restrictionIn,
  type ContextId, type Values,
} from '../../lib/command';
import { bashBlock, blockSize, powershellBlock, type PasteFile } from '../../lib/paste';
import { normalizeName } from '../../lib/names';
import { Input, Select } from '../../components/ui/input';
import { Switch } from '../../components/ui/switch';
import { CopyButton, Highlighted } from '../../components/CodeBlock';
import { Section } from '../../components/PageHeader';
import { ApprovalBadge } from '../../components/badges';
import { useLoadedCatalog } from '../../app/catalog';
import { approvalContextsFor, approvalsOn, contextLabel, STATE_LABEL } from '../../lib/approval';
import { cn } from '../../lib/utils';

function ListInput({ id, values, onChange, invalid, placeholder }: { id: string; values: string[]; onChange: (v: string[]) => void; invalid?: boolean; placeholder?: string }) {
  const [draft, setDraft] = useState('');
  const add = () => {
    const parts = draft.split(',').map((s) => s.trim()).filter(Boolean);
    if (parts.length) onChange([...values, ...parts]);
    setDraft('');
  };
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') { e.preventDefault(); add(); }
    if (e.key === 'Backspace' && !draft && values.length) onChange(values.slice(0, -1));
  };
  return (
    <div className={cn('flex min-h-8 flex-wrap items-center gap-1 rounded-sm border border-line-strong bg-bg px-1.5 py-1 focus-within:border-blue', invalid && 'border-fail/70')}>
      {values.map((v, i) => (
        <span key={i} className="inline-flex items-center gap-1 rounded-xs bg-hover px-1.5 py-px font-mono text-[11.5px] text-fg">
          {v}
          <button type="button" aria-label={`Remove ${v}`} onClick={() => onChange(values.filter((_, j) => j !== i))} className="text-fg-3 hover:text-fg"><X className="size-3" /></button>
        </span>
      ))}
      <input id={id} value={draft} onChange={(e) => setDraft(e.target.value)} onKeyDown={onKey} onBlur={add}
        placeholder={values.length ? '' : placeholder ?? 'Type a value, press Enter'} className="h-6 min-w-[120px] flex-1 bg-transparent px-1 text-[13px] text-fg outline-none placeholder:text-fg-3" />
      {draft && <button type="button" onClick={add} aria-label="Add value" className="text-fg-3 hover:text-fg"><Plus className="size-3.5" /></button>}
    </div>
  );
}

function hintFor(p: ScriptParameter): string | null {
  const bits: string[] = [];
  if (p.range) bits.push(`${p.range.min}–${p.range.max}`);
  if (p.default && p.default.text) bits.push(`default ${p.default.text}`);
  if (p.kind === 'path' || /OutputPath|output|ReportPath|InputPath|WatchlistPath|watchlist/i.test(p.name)) bits.push('folder or file path');
  return bits.length ? bits.join(' · ') : null;
}

export function CommandBuilder({ tool, variant, platform }: { tool: Tool; variant: ScriptVariant; platform: Platform }) {
  const { settings, update } = useSettings();
  const contexts = contextsFor(variant, platform);
  const [context, setContext] = useState<ContextId>(contexts[0].id);
  const [set, setSet] = useState<string | undefined>(variant.defaultParameterSet ?? variant.parameterSets[0]);
  const [values, setValues] = useState<Values>(() => initialValues(tool, variant, platform));
  const catalog = useLoadedCatalog();
  const ctx = CONTEXTS[context];

  const params = parametersFor(variant, set);
  const rmmParam = params.find(isRmmParam);
  const rmmOn = ctx.rmm || (!!rmmParam && values[rmmParam.name] === true);

  const result = useMemo(
    () => buildCommand({ tool, variant, platform, context, parameterSet: set, values, settings: settings.builder }),
    [tool, variant, platform, context, set, values, settings.builder],
  );
  const held = heldContexts(variant, platform);
  const isPaste = context === 'paste-windows' || context === 'paste-unix';
  const [block, setBlock] = useState<{ text: string | null; error: string | null }>({ text: null, error: null });

  useEffect(() => {
    if (!isPaste || result.errors.length) { setBlock({ text: null, error: null }); return; }
    let cancelled = false;
    const load = async (path: string, sha?: string): Promise<PasteFile> => {
      const r = await fetch(`${import.meta.env.BASE_URL}files/${path}`);
      if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
      const bytes = new Uint8Array(await r.arrayBuffer());
      const digest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))).map((b) => b.toString(16).padStart(2, '0')).join('');
      if (sha && digest !== sha) throw new Error(`${path}: the published file does not match the catalog`);
      return { name: path.split('/').pop()!, bytes, sha256: digest };
    };
    Promise.all([load(variant.path, variant.sha256), ...variant.dataFiles.map((d) => load(d))])
      .then((files) => {
        if (cancelled) return;
        const h = { toolId: tool.id, version: variant.version };
        const text = context === 'paste-windows'
          ? powershellBlock(files, variant.fileName, result.args, h)
          : bashBlock(files, variant.fileName, result.args, h, { sudo: settings.builder.useSudo });
        setBlock({ text, error: null });
      })
      .catch((e: unknown) => { if (!cancelled) setBlock({ text: null, error: e instanceof Error ? e.message : String(e) }); });
    return () => { cancelled = true; };
  }, [isPaste, context, result.args.join('\u0000'), result.errors.length, variant, tool.id, settings.builder.useSudo]); // eslint-disable-line react-hooks/exhaustive-deps

  const errorFor = (name: string) => result.errors.filter((e) => e.param === name).map((e) => e.message);
  const setValue = (name: string, v: Values[string]) => setValues((s) => ({ ...s, [name]: v }));

  const rootKey = context === 'rmm-windows' ? 'rmmWindowsRoot' : context === 'rmm-unix' ? 'rmmUnixRoot'
    : context === 'powershell-file' || context === 'powershell-session' ? 'windowsRoot' : 'unixRoot';
  const shellLang = context === 'bash' || context === 'rmm-unix' || context === 'pwsh' || context === 'paste-unix' ? 'bash' : 'powershell';

  return (
    <div className="grid flex-1 lg:min-h-0 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
      <div className="border-line-strong px-8 py-7 lg:min-h-0 lg:overflow-y-auto lg:border-r max-md:px-5">
        <Section size="sm" title="Where it runs">
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block">
              <span className="ah-label">Execution context</span>
              <Select className="mt-1" value={context} onChange={(e) => setContext(e.target.value as ContextId)}>
                {contexts.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
              </Select>
            </label>
            {!isPaste && (
            <label className="block">
              <span className="ah-label">Toolkit folder</span>
              <Input className="mt-1 font-mono text-[12px]" value={settings.builder[rootKey]} spellCheck={false}
                placeholder={ctx.rmm ? '' : 'current folder'}
                onChange={(e) => update({ builder: { ...settings.builder, [rootKey]: e.target.value } })} />
            </label>
            )}
          </div>
          <p className="mt-2.5 text-[12.5px] text-fg-2">{ctx.description}</p>
          {(variant.delivery[platform] ?? []).filter((d) => (d.id === 'paste' && isPaste) || (d.id === 'rmm' && ctx.rmm)).flatMap((d) => d.reasons).map((r) => (
            <p key={r} className="mt-1 text-[12px] text-fg-3">{r}</p>
          ))}
          <p className="mt-1 font-mono text-[10.5px] text-fg-3">Form documented in {ctx.documentedIn}</p>
          {held.length > 0 && (
            <div className="mt-3 border-l-2 border-line-strong pl-3">
              <div className="ah-label mb-1">Not offered for this script</div>
              {held.map((h) => (
                <p key={h.context.id} className="text-[12.5px] text-fg-3"><span className="text-fg-2">{h.context.label}</span> · {h.status === 'pending' ? 'pending verification' : 'not supported'}: {h.reasons[0]}</p>
              ))}
            </div>
          )}
          {(context === 'bash' || context === 'paste-unix') && (
            <label className="mt-3 flex items-center gap-2 text-[13px] text-fg-2">
              <Switch checked={settings.builder.useSudo} onCheckedChange={(v) => update({ builder: { ...settings.builder, useSudo: v } })} />
              Run with sudo {tool.elevation === 'recommended' ? '(more complete results)' : tool.elevation === 'required' ? '(required for changes)' : ''}
            </label>
          )}
        </Section>

        <Section size="sm" className="mt-9" title="Options" actions={<span className="font-mono text-[10.5px] text-fg-3">{variant.language === 'bash' ? 'from the script header' : 'from param() via the PowerShell parser'}</span>}>
          {variant.parameterSets.length > 1 && (
            <div className="mb-4">
              <span className="ah-label">Parameter set</span>
              <div className="mt-1 flex rounded-sm border border-line-strong p-px" role="radiogroup" aria-label="Parameter set">
                {variant.parameterSets.map((s) => (
                  <button key={s} type="button" role="radio" aria-checked={set === s} onClick={() => setSet(s)}
                    className={cn('h-7 flex-1 rounded-[3px] px-3 text-[12.5px]', set === s ? 'bg-blue-soft text-fg' : 'text-fg-2 hover:text-fg')}>{s}</button>
                ))}
              </div>
              <p className="mt-1 text-[11.5px] text-fg-3">The script declares these as alternative parameter sets: only one applies per run.</p>
            </div>
          )}
          {params.length === 0 && <p className="text-[13px] text-fg-3">This script takes no options.</p>}
          <div className="divide-y divide-line">
            {params.map((p) => {
              if (ctx.rmm && isRmmParam(p)) {
                return <div key={p.name} className="py-2.5 text-[12.5px] text-fg-3"><span className="font-mono text-teal">{p.flag}</span> is always on in this context.</div>;
              }
              const needsRmm = (p.requires ?? []).includes('rmm');
              const dryRun = isDryRunParam(p) ? dryRunOf(variant, platform) : undefined;
              const dryRunHeld = isDryRunParam(p) && !dryRun?.verified;
              const disabled = (needsRmm && !rmmOn) || dryRunHeld;
              const required = isRequired(p, set);
              const errs = errorFor(p.name);
              const id = `opt-${normalizeName(p.name)}`;
              const restriction = restrictionIn(p, ctx);
              const v = values[p.name];
              let control: React.ReactNode;
              if (p.kind === 'switch' || p.kind === 'bool') {
                control = <Switch id={id} checked={v === true} disabled={disabled} onCheckedChange={(on) => setValue(p.name, on)} aria-describedby={`${id}-help`} />;
              } else if (p.validateSet?.length && (p.kind !== 'array' || restriction)) {
                control = (
                  <Select id={id} value={Array.isArray(v) ? v[0] ?? '' : (v as string) ?? ''} onChange={(e) => setValue(p.name, p.kind === 'array' ? (e.target.value ? [e.target.value] : []) : e.target.value)} aria-invalid={errs.length > 0}>
                    <option value="">{p.default ? `Default (${p.default.text})` : 'Not set'}</option>
                    {p.validateSet.map((o) => <option key={o} value={o}>{o}</option>)}
                  </Select>
                );
              } else if (p.validateSet?.length) {
                const cur = (Array.isArray(v) ? v : []) as string[];
                control = (
                  <div className="flex flex-wrap gap-1.5" role="group" aria-labelledby={`${id}-label`}>
                    {p.validateSet.map((o) => {
                      const on = cur.includes(o);
                      return (
                        <button key={o} type="button" aria-pressed={on} onClick={() => setValue(p.name, on ? cur.filter((x) => x !== o) : [...cur, o])}
                          className={cn('h-7 rounded-sm border px-2.5 font-mono text-[12px]', on ? 'border-blue bg-blue-soft text-fg' : 'border-line-strong text-fg-2 hover:text-fg')}>{o}</button>
                      );
                    })}
                  </div>
                );
              } else if (p.kind === 'array') {
                control = <ListInput id={id} values={(Array.isArray(v) ? v : []) as string[]} onChange={(x) => setValue(p.name, x)} invalid={errs.length > 0}
                  placeholder={restriction ? 'One value' : 'Type a value, press Enter'} />;
              } else {
                control = (
                  <Input id={id} value={(v as string) ?? ''} disabled={disabled} spellCheck={false}
                    inputMode={p.kind === 'int' ? 'numeric' : undefined}
                    className={cn(p.kind !== 'int' && 'font-mono text-[12.5px]')}
                    placeholder={p.default?.text ? `Default: ${p.default.text}` : p.kind === 'int' && p.range ? `${p.range.min}–${p.range.max}` : ''}
                    onChange={(e) => setValue(p.name, e.target.value)} aria-invalid={errs.length > 0} aria-describedby={`${id}-help`} />
                );
              }
              const isSwitch = p.kind === 'switch' || p.kind === 'bool';
              return (
                <div key={p.name} className={cn('py-3', disabled && 'opacity-55')}>
                  <div className={cn('flex gap-3', isSwitch ? 'items-start justify-between' : 'flex-col')}>
                    <div className="min-w-0">
                      <label id={`${id}-label`} htmlFor={id} className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-[12.5px] text-teal">{p.flag}</span>
                        {required && <span className="text-[11px] text-blue-text">required</span>}
                        {p.sendsTraffic && <span className="text-[11px] text-warn">network</span>}
                        {hintFor(p) && <span className="font-mono text-[11px] text-fg-3">{hintFor(p)}</span>}
                      </label>
                      <p id={`${id}-help`} className="mt-0.5 text-[12.5px] leading-relaxed text-fg-2">{p.help || <span className="italic text-fg-3">Not documented</span>}</p>
                      {needsRmm && !rmmOn && <p className="mt-0.5 text-[11.5px] text-fg-3">Only in RMM mode.</p>}
                      {dryRunHeld && <p className="mt-0.5 text-[11.5px] text-warn">Not offered: dry-run is not verified on {platform}. {dryRun?.evidence}</p>}
                      {restriction && p.kind === 'array' && <p className="mt-0.5 text-[11.5px] text-warn">One value in this context: {restriction.replace(/^single-value:\s*/, '')}</p>}
                    </div>
                    <div className={cn(isSwitch ? 'pt-0.5' : 'w-full')}>{control}</div>
                  </div>
                  {errs.map((e) => <p key={e} className="mt-1 text-[12px] text-fail" role="alert">{e}</p>)}
                </div>
              );
            })}
          </div>
        </Section>
      </div>

      <div className="space-y-6 bg-sidebar px-8 py-7 max-lg:order-first max-lg:border-b max-lg:border-line-strong lg:min-h-0 lg:overflow-y-auto max-md:px-5">
        {(() => {
          const rows = approvalsOn(tool, platform, approvalContextsFor(context, catalog.rmmPlatforms));
          const best = rows.some((r) => r.state === 'production') ? 'production' : rows.some((r) => r.state === 'pilot') ? 'pilot' : rows.some((r) => r.state === 'revoked') ? 'revoked' : 'none';
          return (
            <section aria-label="Operational approval" className="flex flex-wrap items-start gap-x-3 gap-y-1.5 text-[12.5px]">
              <ApprovalBadge state={best} />
              <span className="min-w-0 flex-1 text-fg-2">
                {rows.map((r) => `${contextLabel(r.context, catalog.rmmPlatforms)}: ${r.state === 'none' ? 'not approved' : STATE_LABEL[r.state].toLowerCase()}`).join(' · ')}
                {best !== 'production' && <span className="block text-fg-3">Not for production customer environments in this context.</span>}
              </span>
            </section>
          );
        })()}
        <section className="overflow-hidden rounded-md border border-line-strong bg-bg" aria-label="Generated command" aria-live="polite">
          <div className="flex h-10 items-center gap-2 border-b border-line bg-surface px-3">
            <Terminal className="size-3.5 text-teal" />
            <span className="text-[12.5px] font-medium text-fg">{isPaste ? 'Paste block' : 'Command'}</span>
            <span className="font-mono text-[11px] text-fg-3">{ctx.label}</span>
            {result.command && !isPaste && <CopyButton text={result.command} label="Copy command" className="ml-auto" />}
            {isPaste && block.text && <CopyButton text={block.text} label="Copy block" className="ml-auto" />}
          </div>
          {result.command && isPaste ? (
            block.error ? <div className="px-4 py-4 text-[13px] text-fail">{block.error}</div>
              : !block.text ? <div className="px-4 py-4 text-[13px] text-fg-3" role="status">Preparing the block…</div>
                : (
                  <div>
                    <div className="border-b border-line px-4 py-2 text-[12px] text-fg-3">
                      {(() => {
                        const z = blockSize(block.text);
                        const limits = catalog.rmmPlatforms.map((r) => r.limits.scriptChars).filter((n): n is number => n !== null);
                        const over = limits.length > 0 && z.chars > Math.min(...limits);
                        return <>{z.lines} lines · {z.chars.toLocaleString()} characters{over ? <span className="text-warn"> · larger than a measured RMM limit: use the package</span> : limits.length === 0 ? ' · RMM console limits not yet measured' : ''}</>;
                      })()}
                      <div>runs: <span className="font-mono text-fg-2">{result.command}</span></div>
                      <div>SHA-256 checks: <span className="text-fg-2">transfer integrity only</span> (detects a cut or altered paste; does not prove who made the file).</div>
                    </div>
                    <pre className="max-h-[46vh] overflow-auto px-4 py-3 font-mono text-[12px] leading-[1.6] text-fg">{block.text.split('\n').slice(0, 8).join('\n')}{'\n'}<span className="text-fg-3">… {block.text.split('\n').length - 14} lines of encoded script …</span>{'\n'}{block.text.split('\n').slice(-7).join('\n')}</pre>
                  </div>
                )
          ) : result.command ? (
            <pre className="whitespace-pre-wrap break-all px-4 py-4 font-mono text-[13px] leading-[1.75] text-fg">
              <Highlighted code={result.command} language={shellLang} />
            </pre>
          ) : (
            <div className="px-4 py-4">
              <div className="flex items-center gap-2 text-[13px] text-fail"><Ban className="size-4" />Fix the options below to get a command.</div>
              <ul className="mt-2 space-y-1">
                {result.errors.map((e, i) => <li key={i} className="text-[12.5px] text-fg-2">{e.message}</li>)}
              </ul>
            </div>
          )}
        </section>

        {result.warnings.length > 0 && (
          <div className="space-y-2">
            {result.warnings.map((w) => (
              <div key={w} role="alert" className={cn('flex gap-2.5 border-l-2 px-3.5 py-2.5 text-[13px]',
                /CHANGES/.test(w) ? 'border-fail bg-fail/[0.07] text-fg' : 'border-warn bg-warn/[0.06] text-fg')}>
                {/CHANGES/.test(w) ? <ShieldAlert className="mt-px size-4 shrink-0 text-fail" /> : <AlertTriangle className="mt-px size-4 shrink-0 text-warn" />}
                <span>{w}</span>
              </div>
            ))}
          </div>
        )}

        <Section size="sm" title="What this command does">
          <p className="text-[13px] text-fg">{tool.purpose ?? variant.synopsis}</p>
          {result.explanation.length > 0 && (
            <ul className="mt-2.5 space-y-1.5 border-t border-line pt-2.5">
              {result.explanation.map((e) => <li key={e} className="text-[12.5px] text-fg-2"><span className="font-mono text-teal">{e.split(':')[0]}</span>:{e.slice(e.indexOf(':') + 1)}</li>)}
            </ul>
          )}
          {result.notes.length > 0 && (
            <ul className="mt-2.5 space-y-1.5 border-t border-line pt-2.5">
              {result.notes.map((n) => <li key={n} className="flex gap-2 text-[12.5px] text-fg-2"><Info className="mt-0.5 size-3.5 shrink-0 text-fg-3" />{n}</li>)}
            </ul>
          )}
        </Section>
        <p className="text-[12px] leading-relaxed text-fg-3">
          Automation Hub never runs commands. Review the command and the script before running it, and use it only on systems you are asked to support.
        </p>
      </div>
    </div>
  );
}
