export type RecognizerSource =
  | 'custom_party'
  | 'jurisdiction_pack'
  | 'builtin_email'
  | 'builtin_amount'
  | 'context_enhancer'
  | 'ner_plugin';

export interface RecognizerResult {
  readonly entity_type: string;
  readonly start: number;
  readonly end: number;
  readonly score: number;
  readonly source: RecognizerSource;
  readonly rule_id?: string;
  readonly case_insensitive_key?: boolean;
}

export interface Recognizer {
  readonly id: string;
  readonly source: RecognizerSource;
  analyze(text: string): RecognizerResult[];
}

export interface OperatorContext {
  readonly cleanText: string;
  readonly results: readonly RecognizerResult[];
}

export interface OperatorOutput {
  readonly redacted_text: string;
  readonly local_vault: Record<string, string>;
  readonly stats: Record<string, number>;
  readonly total_redactions: number;
}

export interface Operator {
  readonly name: string;
  apply(context: OperatorContext): OperatorOutput;
}
