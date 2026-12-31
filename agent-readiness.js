const SITE_MCP_TOOLS = [
  {
    name: 'get_wristcrew_beta_overview',
    description: 'Return Wristcrew Beta overview, iPhone TestFlight and Mac beta status, Sign in with Apple privacy controls, and waitlist URL.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'get_wristcrew_whats_new',
    description: 'Return recent Wristcrew Beta development updates and how far each has been tested.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'get_wristcrew_waitlist_info',
    description: 'Return how to join the Wristcrew Beta waitlist for iPhone (TestFlight) and Mac (macOS).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
];

export const HOME_MARKDOWN = `# Wristcrew Beta — Ask about your projects by voice or text

> Wristcrew Beta is in active development for iPhone (TestFlight first) and Mac (macOS)—built with Sign in with Apple, explicit consent before anything is sent to Google Gemini, and per-user data isolation.

## Platforms
- **iPhone (TestFlight first):** Voice orb, typed chat, project cards, and explicit privacy controls. Planned via Apple TestFlight before App Store launch.
- **Mac (macOS, in development):** Fast keyboard search across local project notes and conversation history, menu-bar voice talk, and AI answers.
- **Apple Watch (Planned):** Quick voice questions from the wrist; not yet promised for the first iPhone beta.

## Join the Wristcrew Beta waitlist
- Web sign-up form (iPhone beta, Mac beta, or both): https://wristcrew.app/#waitlist
- Eligibility: 18 or older. Nothing is for sale today; no subscription or trial.
- Support & removal requests: igor+wristcrew@igorganapolsky.com

## Links
- What's new: https://wristcrew.app/whats-new
- Privacy Policy: https://wristcrew.app/privacy
- Terms of Use: https://wristcrew.app/terms
- Offline Swift demo: https://github.com/IgorGanapolsky/wristcrew
- Site MCP Server: https://wristcrew.app/mcp
`;

export function estimateMarkdownTokens(markdown) {
  return Math.max(1, Math.ceil(String(markdown || '').length / 4));
}

export function prefersMarkdown(req, pathname) {
  if (pathname === '/index.md') return true;
  const accept = String(req.headers.accept || '').toLowerCase();
  return accept.includes('text/markdown');
}

export function handleSiteMcpRequest(payload) {
  if (!payload || typeof payload !== 'object' || payload.jsonrpc !== '2.0') {
    return { status: 400, body: { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } } };
  }
  const { id = null, method, params = {} } = payload;
  if (method === 'notifications/initialized') {
    return { status: 202, body: null };
  }
  if (method === 'initialize') {
    const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : '2025-03-26';
    return {
      status: 200,
      body: {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: requested === '2026-07-28' ? '2026-07-28' : '2025-03-26',
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: 'wristcrew-site', version: '1.1.0' },
          instructions: 'Public read-only MCP server for Wristcrew Beta (https://wristcrew.app).',
        },
      },
    };
  }
  if (method === 'ping') {
    return { status: 200, body: { jsonrpc: '2.0', id, result: {} } };
  }
  if (method === 'tools/list') {
    return { status: 200, body: { jsonrpc: '2.0', id, result: { tools: SITE_MCP_TOOLS } } };
  }
  if (method === 'tools/call') {
    const name = params?.name;
    let data = null;
    if (name === 'get_wristcrew_beta_overview') {
      data = {
        product: 'Wristcrew Beta',
        status: 'in_development',
        platforms: {
          iphone: 'TestFlight beta planned first, then App Store',
          mac: 'macOS beta in development',
          watch: 'planned',
        },
        privacy: 'Sign in with Apple, explicit consent before Google Gemini requests, per-user isolation, optional device permissions off by default.',
        pricing: 'Nothing for sale today; no subscription or trial.',
        waitlistUrl: 'https://wristcrew.app/#waitlist',
        demoRepo: 'https://github.com/IgorGanapolsky/wristcrew',
      };
    } else if (name === 'get_wristcrew_whats_new') {
      data = {
        url: 'https://wristcrew.app/whats-new',
        installable: false,
        highlights: [
          { date: '2026-12-30', title: 'Add a language', scope: 'Simulated iPhone; real-device voice check pending' },
          { date: '2026-12-30', title: 'Easier on the battery', scope: 'Home screen CPU fell from 1.67% to 0.01% in one iPhone measurement' },
          { date: '2026-12-29', title: 'Several photos in one message', scope: 'Simulated iPhone' },
          { date: '2026-12-29', title: "Type when you can't talk", scope: 'Simulated iPhone' },
          { date: '2026-12-29', title: 'Search', scope: 'Simulated iPhone' },
        ],
      };
    } else if (name === 'get_wristcrew_waitlist_info') {
      data = {
        url: 'https://wristcrew.app/#waitlist',
        endpoint: 'https://wristcrew.app/waitlist',
        platforms: ['iphone', 'mac'],
        eligibility: '18 or older',
        fallbackEmail: 'igor+wristcrew@igorganapolsky.com',
      };
    } else {
      return {
        status: 200,
        body: { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${String(name || '')}` } },
      };
    }
    return {
      status: 200,
      body: {
        jsonrpc: '2.0',
        id,
        result: {
          isError: false,
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        },
      },
    };
  }
  return {
    status: 200,
    body: { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${String(method || '')}` } },
  };
}
