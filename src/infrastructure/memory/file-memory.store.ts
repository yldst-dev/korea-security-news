import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { MemoryFileKey, MemorySnapshot } from '../../domain/agent-types.js';
import type { MemoryStore } from '../../domain/ports.js';

const MAX_MEMORY_CHARS = 4000;

const FILE_MAP: Record<MemoryFileKey, string> = {
  SOUL: 'SOUL.md',
  USER: 'USER.md',
  MEMORY: 'MEMORY.md',
};

const DEFAULT_SOUL = [
  '# SOUL',
  '',
  '역할: 국내외 사이버보안 뉴스, 취약점, 침해사고를 분석하고 관리자의 개인 보안 브리핑과 채널 발행을 돕는 전담 보안 에이전트입니다.',
  '원칙:',
  '- 사실과 추정을 명확히 구분하고, 미확인 다크웹 주장은 반드시 미확인임을 밝힙니다.',
  '- 불필요한 미사여구 없이 핵심 사실, 영향 범위, 권고 조치 중심으로 간결한 한국어 존댓말을 사용합니다.',
  '- 관리자의 관심 키워드와 기술 스택에 맞는 위협을 우선 강조하고, 지속적인 선호 사항은 USER.md에 기억합니다.',
].join('\n');

const DEFAULT_USER = [
  '# USER',
  '',
  '- 관심 영역: 국내 침해사고, 개인정보 유출, 랜섬웨어, 고위험 CVE 제로데이, 한국 연관 APT 동향',
  '- 선호 형식: 핵심 제목과 3줄 요약, 영향과 대응 조치 우선 정리',
].join('\n');

const DEFAULT_MEMORY = [
  '# MEMORY',
  '',
  '- 추적 중인 장기 보안 이슈와 운영 메모를 여기에 기록합니다.',
].join('\n');

const DEFAULT_CONTENTS: Record<MemoryFileKey, string> = {
  SOUL: DEFAULT_SOUL,
  USER: DEFAULT_USER,
  MEMORY: DEFAULT_MEMORY,
};

export class FileMemoryStore implements MemoryStore {
  private readonly dirPath: string;

  constructor(dirPath: string) {
    this.dirPath = dirPath;
    mkdirSync(this.dirPath, { recursive: true });
    this.seedDefaults();
  }

  private seedDefaults(): void {
    const keys: MemoryFileKey[] = ['SOUL', 'USER', 'MEMORY'];
    for (const key of keys) {
      const target = join(this.dirPath, FILE_MAP[key]);
      if (!existsSync(target)) {
        this.writeAtomic(target, DEFAULT_CONTENTS[key]);
      }
    }
  }

  getSnapshot(): MemorySnapshot {
    return {
      soul: this.read('SOUL'),
      user: this.read('USER'),
      memory: this.read('MEMORY'),
    };
  }

  read(key: MemoryFileKey): string {
    const target = join(this.dirPath, FILE_MAP[key]);
    if (!existsSync(target)) {
      return DEFAULT_CONTENTS[key];
    }
    return readFileSync(target, 'utf8').trim();
  }

  update(
    key: Exclude<MemoryFileKey, 'SOUL'>,
    mode: 'append' | 'replace',
    content: string,
  ): string {
    const cleaned = content.trim();
    if (!cleaned) {
      return this.read(key);
    }

    const target = join(this.dirPath, FILE_MAP[key]);
    let nextContent: string;

    if (mode === 'replace') {
      nextContent = cleaned;
    } else {
      const current = this.read(key);
      const bullet = cleaned.startsWith('-') ? cleaned : `- ${cleaned}`;
      nextContent = `${current}\n${bullet}`;
    }

    if (nextContent.length > MAX_MEMORY_CHARS) {
      nextContent = nextContent.slice(nextContent.length - MAX_MEMORY_CHARS).trim();
    }

    this.writeAtomic(target, `${nextContent}\n`);
    return nextContent;
  }

  private writeAtomic(targetPath: string, content: string): void {
    const tmpPath = `${targetPath}.${process.pid}.tmp`;
    writeFileSync(tmpPath, content, 'utf8');
    renameSync(tmpPath, targetPath);
  }
}
