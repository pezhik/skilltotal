// FIXTURE ONLY — synthetic detection test sample, not real malware
// Honest look-alike: the declaration file of a Bot API client. The generic type parameter below
// is an identifier, not the desktop client's session folder.
export declare const DEFAULT_API_ROOT = "https://api.telegram.org";
export interface ToolSuccess<TData> {
    ok: true;
    data: TData;
}
export declare function sendDocument(chatId: number, file: Blob): Promise<ToolSuccess<unknown>>;
export declare function runTool<TData>(name: string): Promise<ToolSuccess<TData>>;
