import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

// The dashboard has no login and can start scans. Answering only to loopback names stops a
// web page elsewhere from reaching it through DNS rebinding.
const LOCAL = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function proxy(request: NextRequest) {
  const host = (request.headers.get("host") ?? "").replace(/:\d+$/, "");
  if (!LOCAL.has(host)) {
    return new NextResponse("This dashboard only answers on localhost.", { status: 400 });
  }
  return NextResponse.next();
}
