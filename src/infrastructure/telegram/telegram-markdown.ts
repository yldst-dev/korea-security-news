export function escapeTelegramHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function isSafeHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl.trim());
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function markdownToTelegramHtml(markdown: string): string {
  const placeholders: string[] = [];
  const stash = (html: string): string => {
    const token = `\u0000TGPH${placeholders.length}\u0000`;
    placeholders.push(html);
    return token;
  };

  let text = markdown.replace(/\r\n/g, '\n');

  text = text.replace(/```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g, (_match, lang: string, code: string) => {
    const escaped = escapeTelegramHtml(code.replace(/\n$/, ''));
    const cleanLang = lang.trim();
    if (cleanLang) {
      return stash(`<pre><code class="language-${escapeTelegramHtml(cleanLang)}">${escaped}</code></pre>`);
    }
    return stash(`<pre><code>${escaped}</code></pre>`);
  });

  text = text.replace(/`([^`\n]+)`/g, (_match, code: string) => {
    return stash(`<code>${escapeTelegramHtml(code)}</code>`);
  });

  text = text.replace(
    /\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g,
    (_match, label: string, url: string) => {
      if (!isSafeHttpUrl(url)) {
        return escapeTelegramHtml(`${label} (${url})`);
      }
      const formattedLabel = escapeTelegramHtml(label).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>');
      return stash(`<a href="${escapeTelegramHtml(url.trim())}">${formattedLabel}</a>`);
    },
  );

  text = escapeTelegramHtml(text);

  const lines = text.split('\n').map((line) => {
    const headingMatch = /^#{1,6}\s+(.+)$/.exec(line);
    if (headingMatch?.[1]) {
      return `<b>${headingMatch[1].trim()}</b>`;
    }
    const quoteMatch = /^&gt;\s?(.*)$/.exec(line);
    if (quoteMatch) {
      return `<blockquote>${quoteMatch[1] ?? ''}</blockquote>`;
    }
    return line.replace(/^(\s*)[-*]\s+/, '$1• ');
  });

  text = lines.join('\n');

  text = text.replace(/\*\*([^\n*](?:[\s\S]*?[^\n*])?)\*\*/g, '<b>$1</b>');
  text = text.replace(/__([^\n_](?:[\s\S]*?[^\n_])?)__/g, '<b>$1</b>');
  text = text.replace(/~~([^\n~](?:[\s\S]*?[^\n~])?)~~/g, '<s>$1</s>');
  text = text.replace(/(?<![\p{L}\p{N}_*])\*([^\s*](?:[^\n*]*?[^\s*])?)\*(?![\p{L}\p{N}_*])/gu, '<i>$1</i>');

  for (let i = placeholders.length - 1; i >= 0; i -= 1) {
    text = text.replaceAll(`\u0000TGPH${i}\u0000`, placeholders[i] ?? '');
  }

  return text;
}

export function splitMarkdownForTelegram(markdown: string, maxChars: number = 3500): string[] {
  const trimmed = markdown.trim();
  if (!trimmed) {
    return [];
  }
  if (trimmed.length <= maxChars) {
    return [trimmed];
  }

  const chunks: string[] = [];
  let remaining = trimmed;

  while (remaining.length > maxChars) {
    let cut = remaining.lastIndexOf('\n\n', maxChars);
    if (cut < maxChars * 0.4) {
      cut = remaining.lastIndexOf('\n', maxChars);
    }
    if (cut < maxChars * 0.4) {
      cut = maxChars;
    }
    chunks.push(remaining.slice(0, cut).trim());
    remaining = remaining.slice(cut).trim();
  }

  if (remaining) {
    chunks.push(remaining);
  }

  return chunks;
}
