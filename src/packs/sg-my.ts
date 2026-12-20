import type { JurisdictionPack } from '../types.ts';

const NRIC_WEIGHTS = [2, 7, 6, 5, 4, 3, 2] as const;

const NRIC_TABLES: Record<string, readonly string[]> = {
  S: ['J', 'Z', 'I', 'H', 'G', 'F', 'E', 'D', 'C', 'B', 'A'],
  T: ['J', 'Z', 'I', 'H', 'G', 'F', 'E', 'D', 'C', 'B', 'A'],
  F: ['X', 'W', 'U', 'T', 'R', 'Q', 'P', 'N', 'M', 'L', 'K'],
  G: ['X', 'W', 'U', 'T', 'R', 'Q', 'P', 'N', 'M', 'L', 'K'],
  M: ['X', 'W', 'U', 'T', 'R', 'Q', 'P', 'N', 'J', 'L', 'K'],
};

const NRIC_OFFSETS: Record<string, number> = { S: 0, T: 4, F: 0, G: 4, M: 3 };

const VALID_MY_PB = new Set([
  '01','02','03','04','05','06','07','08','09','10','11','12','13','14','15','16',
  '21','22','23','24','25','26','27','28','29','30','31','32','33','34','35','36',
  '37','38','39','40','41','42','43','44','45','46','47','48','49','50','51','52',
  '53','54','55','56','57','58','59','60','61','62','63','64','65','66','67','68',
  '71','72','74','75','76','77','78','79','82','83','84','85','86','87','88','89',
  '90','91','92','93','98','99',
]);

const VALID_UEN_TYPES = new Set([
  'LP','LL','FC','PF','RF','MQ','MM','NB','CC','CS','MB','FM','GS','DP','CP','NR',
  'CM','CD','MD','HS','VH','CH','MH','CL','XL','CX','HC','RP','TU','TC','FB','FN',
  'PA','PB','SS','MC','SM','GA','GB','VC',
]);

const DAYS_IN_MONTH = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] as const;

const MYKAD_CONTEXT_HINT = /\b(?:mykad|nric|ic(?:\s*no\.?)?|k\/p|kad\s+pengenalan|identity\s+card)\b/i;

/** Validates Singapore NRIC/FIN checksum (S, T, F, G, M prefixes). */
export function isValidSgNric(value: string): boolean {
  const n = String(value || '').trim().toUpperCase();
  if (!/^[STFGM]\d{7}[A-Z]$/.test(n)) return false;
  let sum = NRIC_OFFSETS[n[0]];
  for (let i = 0; i < 7; i += 1) {
    sum += Number(n[i + 1]) * NRIC_WEIGHTS[i];
  }
  return n[8] === NRIC_TABLES[n[0]][sum % 11];
}

/** Validates Malaysia MyKad structure, calendar date (including leap years), and JPN place-of-birth code. */
export function isValidMyMykad(value: string): boolean {
  const d = String(value || '').replace(/[-\u2010-\u2013\u2212]/g, '').trim();
  if (!/^\d{12}$/.test(d)) return false;
  const yy = Number(d.slice(0, 2));
  const month = Number(d.slice(2, 4));
  const day = Number(d.slice(4, 6));
  const pb = d.slice(6, 8);
  if (month < 1 || month > 12) return false;
  const maxDay = month === 2 && yy % 4 === 0 ? 29 : DAYS_IN_MONTH[month];
  return day >= 1 && day <= maxDay && VALID_MY_PB.has(pb);
}

/** Validates Singapore UEN formats (local companies and registered entities). */
export function isValidSgUen(value: string): boolean {
  const n = String(value || '').trim().toUpperCase();
  if (/^(19|20)\d{7}[A-Z]$/.test(n)) return true;
  if (/^[TSR]\d{2}[A-Z]{2}\d{4}[A-Z]$/.test(n)) return VALID_UEN_TYPES.has(n.slice(3, 5));
  return false;
}

export function createSgMyPack(options: { strictMykadContext?: boolean } = {}): JurisdictionPack {
  const strictMykadContext = options.strictMykadContext !== false;

  return {
    id: 'sg-my',
    name: 'Singapore & Malaysia (PDPA / SIAC / AIAC)',
    redactionRules: [
      {
        id: 'sg_nric',
        category: 'SG_NRIC',
        pattern: /\b([STFGM]\d{7}[A-Z])\b/gi,
        validate: (match) => isValidSgNric(match),
      },
      {
        id: 'my_mykad',
        category: 'MY_MYKAD',
        pattern: /\b(\d{6}[-\u2010-\u2013\u2212]\d{2}[-\u2010-\u2013\u2212]\d{4}|\d{12})\b/g,
        validate: (match, fullText, offset) => {
          if (!isValidMyMykad(match)) return false;
          if (/[-\u2010-\u2013\u2212]/.test(match)) return true;
          if (!strictMykadContext) return true;
          const lookbehind = fullText.slice(Math.max(0, offset - 40), offset);
          return MYKAD_CONTEXT_HINT.test(lookbehind);
        },
      },
      {
        id: 'sg_uen',
        category: 'SG_UEN',
        pattern: /\b((?:19|20)\d{7}[A-Z]|[TSR]\d{2}[A-Z]{2}\d{4}[A-Z])\b/g,
        validate: (match) => isValidSgUen(match),
      },
      {
        id: 'sg_my_phone',
        category: 'SG_MY_PHONE',
        pattern: /(?:\+65[\s-]?\d{4}[\s-]?\d{4}|\+60[\s-]?\d{1,2}[\s-]?\d{3,4}[\s-]?\d{4})\b/g,
      },
    ],
    riskClauses: [
      {
        id: 'pdpa_data_transfer',
        pattern: /\bPDPA\b|\bpersonal data\b|\bcross-border transfer\b|\bdata breach\b/i,
      },
      {
        id: 'governing_law_sg_my',
        pattern: /\bSIAC\b|\bAIAC\b|\blaws of Singapore\b|\blaws of Malaysia\b/i,
      },
    ],
  };
}

export const sgMyPack: JurisdictionPack = createSgMyPack();
