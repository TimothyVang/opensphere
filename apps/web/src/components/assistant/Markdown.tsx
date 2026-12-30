import { Check, Copy } from "lucide-react";
import { memo, useState, type ReactNode } from "react";

/**
 * Repairs incomplete trailing Markdown tokens while an LLM response is actively streaming
 * (clean-room MIT implementation of the unterminated-block healing pattern).
 */
export function healStreamingMarkdown(raw: string): string {
  let text = raw;
  const fenceMatches = text.match(/^```/gm);
  if (fenceMatches && fenceMatches.length % 2 === 1) {
    return `${text}\n\`\`\``;
  }
  const lastNl = text.lastIndexOf("\n");
  const tail = text.slice(lastNl + 1);
  const backticks = (tail.match(/`/g) ?? []).length;
  if (backticks % 2 === 1) {
    text += "`";
  } else {
    const bolds = (tail.match(/\*\*/g) ?? []).length;
    if (bolds % 2 === 1) text += "**";
  }
  return text;
}

function safeHref(url: string): string | null {
  const trimmed = url.trim();
  if (/^(https?:\/\/|mailto:)/i.test(trimmed)) return trimmed;
  return null;
}

/** Inline: **bold**, *italic*, `code`, [label](https://...). Builds React nodes only (never raw HTML). */
function inline(text: string, key: string): ReactNode[] {
  const out: ReactNode[] = [];
  const re = /(\*\*[^*\n]+\*\*|`[^`\n]+`|\[[^\]\n]+\]\([^)\s]+\)|\*[^*\s][^*\n]*\*)/g;
  let last = 0;
  let i = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const t = m[0];
    if (t.startsWith("**")) {
      out.push(<strong key={`${key}-${i++}`}>{t.slice(2, -2)}</strong>);
    } else if (t.startsWith("`")) {
      out.push(
        <code key={`${key}-${i++}`} className="mono os-md-code">
          {t.slice(1, -1)}
        </code>,
      );
    } else if (t.startsWith("[")) {
      const closeBracket = t.indexOf("](");
      const label = t.slice(1, closeBracket);
      const href = safeHref(t.slice(closeBracket + 2, -1));
      if (href) {
        out.push(
          <a key={`${key}-${i++}`} href={href} target="_blank" rel="noopener noreferrer" className="link">
            {label}
          </a>,
        );
      } else {
        out.push(label);
      }
    } else {
      out.push(<em key={`${key}-${i++}`}>{t.slice(1, -1)}</em>);
    }
    last = m.index + t.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function CodeBlock({ lang, code }: { lang: string; code: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="os-md-pre-wrap">
      <div className="os-md-pre-bar">
        <span className="mono">{lang || "code"}</span>
        <button
          type="button"
          className="os-md-copy"
          onClick={() => {
            void navigator.clipboard?.writeText(code);
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          }}
          aria-label={copied ? "Copied code" : "Copy code"}
        >
          {copied ? <Check size={11} aria-hidden="true" /> : <Copy size={11} aria-hidden="true" />} {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="mono os-md-pre">
        <code>{code}</code>
      </pre>
    </div>
  );
}

function splitTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return trimmed.split("|").map((c) => c.trim());
}

/** Safe, memoized streaming Markdown renderer: headings, lists, GFM tables, fenced code blocks, quotes, links. */
export const Markdown = memo(function Markdown({ text, streaming }: { text: string; streaming?: boolean }) {
  const source = streaming ? healStreamingMarkdown(text) : text;
  const blocks: ReactNode[] = [];
  const lines = source.replace(/\r/g, "").split("\n");
  let list: { ordered: boolean; items: string[] } | null = null;

  const flushList = () => {
    if (!list) return;
    const items = list.items.map((it, j) => <li key={j}>{inline(it, `li${blocks.length}-${j}`)}</li>);
    blocks.push(list.ordered ? <ol key={blocks.length}>{items}</ol> : <ul key={blocks.length}>{items}</ul>);
    list = null;
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx]!.trimEnd();

    // Fenced code block
    if (line.trimStart().startsWith("```")) {
      flushList();
      const lang = line.trimStart().slice(3).trim();
      const codeLines: string[] = [];
      idx++;
      while (idx < lines.length && !lines[idx]!.trimStart().startsWith("```")) {
        codeLines.push(lines[idx]!);
        idx++;
      }
      blocks.push(<CodeBlock key={blocks.length} lang={lang} code={codeLines.join("\n")} />);
      continue;
    }

    // GFM pipe table
    if (
      line.includes("|") &&
      idx + 1 < lines.length &&
      /^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$/.test(lines[idx + 1]!)
    ) {
      flushList();
      const headers = splitTableRow(line);
      idx += 2;
      const rows: string[][] = [];
      while (idx < lines.length && lines[idx]!.includes("|") && lines[idx]!.trim() !== "") {
        rows.push(splitTableRow(lines[idx]!));
        idx++;
      }
      idx--;
      blocks.push(
        <div key={blocks.length} className="os-gen-scroll">
          <table className="table os-gen-table">
            <thead>
              <tr>
                {headers.map((h, hIdx) => (
                  <th key={hIdx}>{inline(h, `th${blocks.length}-${hIdx}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, rIdx) => (
                <tr key={rIdx}>
                  {headers.map((_, cIdx) => (
                    <td key={cIdx}>{inline(r[cIdx] ?? "", `td${blocks.length}-${rIdx}-${cIdx}`)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    const bullet = /^\s*[-*•]\s+(.*)$/.exec(line);
    const numbered = /^\s*\d+[.)]\s+(.*)$/.exec(line);
    if (bullet || numbered) {
      const ordered = Boolean(numbered);
      if (!list || list.ordered !== ordered) {
        flushList();
        list = { ordered, items: [] };
      }
      list.items.push((bullet ?? numbered)![1]!);
      continue;
    }

    flushList();
    if (!line.trim()) continue;

    if (line.trimStart().startsWith("> ")) {
      blocks.push(
        <blockquote key={blocks.length} className="os-md-quote">
          {inline(line.trimStart().slice(2), `q${blocks.length}`)}
        </blockquote>,
      );
      continue;
    }

    const h = /^(#{1,4})\s+(.*)$/.exec(line);
    if (h) blocks.push(<div key={blocks.length} className="os-md-h">{inline(h[2]!, `h${blocks.length}`)}</div>);
    else blocks.push(<p key={blocks.length}>{inline(line, `p${blocks.length}`)}</p>);
  }
  flushList();
  return (
    <div className="os-md">
      {blocks}
      {streaming && <span className="os-stream-caret" aria-hidden="true" />}
    </div>
  );
});
