export interface EmbeddedAssetPayload {
  readonly contentType: string;
  readonly immutable: boolean;
  readonly base64: string;
}

export const EMBEDDED_BUNDLE: {
  readonly schemaSql: string;
  readonly skillMd: string | null;
  readonly webAssets: Readonly<Record<string, EmbeddedAssetPayload>>;
} = {
  schemaSql: "",
  skillMd: null,
  webAssets: {},
};
