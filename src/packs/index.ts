import type { JurisdictionId, JurisdictionPack } from '../types.ts';
import { createSgMyPack } from './sg-my.ts';
import { usUkPack } from './us-uk.ts';

export const DEFAULT_JURISDICTIONS: readonly JurisdictionId[] = ['us-uk', 'sg-my'];
const SUPPORTED_JURISDICTIONS = new Set<string>(['us-uk', 'sg-my']);

export function resolveJurisdictionPacks(
  jurisdictions: readonly JurisdictionId[] = DEFAULT_JURISDICTIONS,
  options: { strictMykadContext?: boolean } = {}
): JurisdictionPack[] {
  const unique = Array.from(new Set(jurisdictions));
  const packs: JurisdictionPack[] = [];
  for (const id of unique) {
    if (!SUPPORTED_JURISDICTIONS.has(id)) {
      throw new Error(`UNSUPPORTED_JURISDICTION: "${String(id)}" is not a supported jurisdiction pack.`);
    }
    if (id === 'us-uk') {
      packs.push(usUkPack);
    } else if (id === 'sg-my') {
      packs.push(createSgMyPack({ strictMykadContext: options.strictMykadContext }));
    }
  }
  return packs;
}
