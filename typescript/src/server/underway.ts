/**
 * What is being done with what the accounts have, so that what a deleted account leaves is erased after it.
 *
 * A request reads its token, then writes. An account deleted in between would leave what the request writes to
 * whoever is given its name next (L-5.7-7). So the account goes first, which no request that starts later passes; then
 * settle() waits for those that had started, and only then is what is kept of it erased.
 */
export class Underway {
  readonly #open = new Set<Promise<void>>();

  /** Runs `work`, which reads whether an account is there, then writes for it. Nothing holds it back. */
  run<T>(work: () => Promise<T>): Promise<T> {
    const doing = work();
    const over = (): void => {
      this.#open.delete(ended);
    };
    const ended: Promise<void> = doing.then(over, over);
    this.#open.add(ended);
    return doing;
  }

  /** Once all the work open now has ended; what starts meanwhile is let be. */
  async settle(): Promise<void> {
    await Promise.all(this.#open);
  }
}
