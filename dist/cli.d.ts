export interface CliIo {
    stdout: (text: string) => void;
    stderr: (text: string) => void;
    env: Record<string, string | undefined>;
}
export declare function runCli(argv: string[], io?: CliIo): Promise<number>;
