import { SCHEMA } from "../base.ts";
import type { QueuePlace } from "../generated/models.ts";
import { AppOffline } from "./app_offline.ts";
import { emptyResponse, HttpProblem, jsonResponse, type ServerRequest, type ServerResponse } from "./http.ts";
import type { Account } from "./library.ts";
import { checkHold, type FileLine, placeDocument } from "./line.ts";

/**
 * The line for files (SPEC.md § 25): where a device stands, giving its place back, and its passes, the caller's alone
 * (L-25.1-9). A file's own part of it is in `AppLibrary`.
 */
export abstract class AppQueue extends AppOffline {
  /**
   * A turn has come for a device, the `key` of its LineCaller, and waits `hold` seconds for it (10 to 600): it learns it
   * by the event `turn` (SPEC.md § 18.2), when it listens, and asks for its file again without waiting.
   */
  async turnCame(key: string, hold = 60): Promise<void> {
    await this.emit("turn", { hold: checkHold(hold) }, { caller: key });
  }

  private static said(request: ServerRequest, place: QueuePlace): ServerResponse {
    const response = jsonResponse(request, { schema: SCHEMA, ...placeDocument(place) });
    response.headers.set("Cache-Control", "no-store"); // it is of the moment (L-25.2-4)
    return response;
  }

  async hQueue(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const line = this.queue as FileLine;
    const caller = this.lineCaller(request, account);
    if (request.method !== "DELETE") return AppQueue.said(request, await line.look(caller));
    await line.leave(caller);
    const response = emptyResponse(request, 204);
    response.headers.set("Cache-Control", "no-store");
    return response;
  }

  async hQueuePass(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const place = await (this.queue as FileLine).usePass(this.lineCaller(request, account));
    if (place === undefined)
      throw new HttpProblem(409, "conflict", "This device has no place to put forward, or no pass is left.");
    return AppQueue.said(request, place);
  }
}
