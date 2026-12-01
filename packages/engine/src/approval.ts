import type { AgentRequest, ApprovalTicket, GrantPolicy } from './types.js';

export const DEFAULT_SESSION_TTL_MS = 15 * 60_000;

export class ApprovalGate {
  private killSwitchActive = false;
  private tickets = new Map<string, ApprovalTicket>();
  /** Maps grantId -> active session expiry timestamp (ms). */
  private activeSessions = new Map<string, number>();
  /** Tracks one-shot approved request IDs. */
  private onceApproved = new Set<string>();
  /** Tracks explicitly banished request IDs. */
  private banished = new Set<string>();

  isKilled(): boolean {
    return this.killSwitchActive;
  }

  triggerKillSwitch(): void {
    this.killSwitchActive = true;
    this.activeSessions.clear();
    this.onceApproved.clear();
    for (const [id, ticket] of this.tickets.entries()) {
      if (ticket.status === 'pending') {
        this.tickets.set(id, { ...ticket, status: 'banished', decidedAt: Date.now() });
      }
    }
  }

  releaseKillSwitch(): void {
    this.killSwitchActive = false;
  }

  reset(): void {
    this.killSwitchActive = false;
    this.tickets.clear();
    this.activeSessions.clear();
    this.onceApproved.clear();
    this.banished.clear();
  }

  getActiveSessionExpiry(grantId: string, now = Date.now()): number | null {
    const exp = this.activeSessions.get(grantId);
    if (!exp) return null;
    if (exp <= now) {
      this.activeSessions.delete(grantId);
      return null;
    }
    return exp;
  }

  checkAuthorization(
    request: AgentRequest,
    grant: GrantPolicy,
    canonicalPath: string,
    now = Date.now(),
  ): { state: 'approved' | 'pending' | 'banished'; ticket?: ApprovalTicket; detail: string } {
    if (grant.approval === 'none') {
      return { state: 'approved', detail: 'Grant requires no interactive approval.' };
    }

    if (this.banished.has(request.id)) {
      return {
        state: 'banished',
        ticket: this.findTicketByRequest(request.id),
        detail: 'Request was explicitly banished by the human operator.',
      };
    }

    if (this.onceApproved.has(request.id)) {
      return {
        state: 'approved',
        ticket: this.findTicketByRequest(request.id),
        detail: 'Authorized via single-use human seal.',
      };
    }

    if (grant.approval === 'session') {
      const sessionExp = this.getActiveSessionExpiry(grant.id, now);
      if (sessionExp !== null) {
        const remainingMin = Math.max(1, Math.ceil((sessionExp - now) / 60_000));
        return {
          state: 'approved',
          detail: `Authorized under active human approval session (${remainingMin}m remaining).`,
        };
      }
    }

    let ticket = this.findTicketByRequest(request.id);
    if (!ticket) {
      ticket = {
        id: `tkt_${request.id}`,
        requestId: request.id,
        grantId: grant.id,
        agentName: request.agentName,
        tool: request.tool,
        method: request.method,
        targetUrl: request.url,
        canonicalPath,
        itemRef: grant.itemRef,
        reason: request.reason ?? 'No reason supplied by agent.',
        createdAt: now,
        status: 'pending',
      };
      this.tickets.set(ticket.id, ticket);
    }

    return {
      state: 'pending',
      ticket,
      detail: `Paused at CryptGate: waiting for human operator to stamp "${grant.approval}" approval for ${grant.itemRef}.`,
    };
  }

  approveOnce(ticketId: string, now = Date.now()): ApprovalTicket | null {
    const ticket = this.tickets.get(ticketId);
    if (!ticket) return null;
    const updated: ApprovalTicket = {
      ...ticket,
      status: 'approved-once',
      decidedAt: now,
    };
    this.tickets.set(ticketId, updated);
    this.onceApproved.add(ticket.requestId);
    this.banished.delete(ticket.requestId);
    return updated;
  }

  approveSession(
    ticketId: string,
    ttlMs = DEFAULT_SESSION_TTL_MS,
    now = Date.now(),
  ): ApprovalTicket | null {
    const ticket = this.tickets.get(ticketId);
    if (!ticket) return null;
    const expiresAt = now + ttlMs;
    const updated: ApprovalTicket = {
      ...ticket,
      status: 'approved-session',
      decidedAt: now,
      sessionExpiresAt: expiresAt,
    };
    this.tickets.set(ticketId, updated);
    this.activeSessions.set(ticket.grantId, expiresAt);
    this.onceApproved.add(ticket.requestId);
    this.banished.delete(ticket.requestId);
    return updated;
  }

  banish(ticketId: string, now = Date.now()): ApprovalTicket | null {
    const ticket = this.tickets.get(ticketId);
    if (!ticket) return null;
    const updated: ApprovalTicket = {
      ...ticket,
      status: 'banished',
      decidedAt: now,
    };
    this.tickets.set(ticketId, updated);
    this.banished.add(ticket.requestId);
    this.onceApproved.delete(ticket.requestId);
    return updated;
  }

  listTickets(): ApprovalTicket[] {
    return Array.from(this.tickets.values()).sort((a, b) => b.createdAt - a.createdAt);
  }

  private findTicketByRequest(requestId: string): ApprovalTicket | undefined {
    return this.tickets.get(`tkt_${requestId}`);
  }
}
