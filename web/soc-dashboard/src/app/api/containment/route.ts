import { NextRequest, NextResponse } from 'next/server';

export const runtime = 'edge';

export async function POST(req: NextRequest) {
  try {
    const configuredToken = process.env.AEGIS_API_TOKEN;
    if (configuredToken) {
      const authHeader = req.headers.get('authorization') || '';
      const token = authHeader.replace(/^Bearer\s+/i, '').trim() || req.headers.get('x-aegis-token') || '';
      if (token !== configuredToken) {
        return NextResponse.json({ success: false, error: 'Unauthorized containment request' }, { status: 401 });
      }
    }

    const body = await req.json().catch(() => ({}));
    const pid = Number(body.pid) || 4096;
    const action = String(body.action || 'SHUNT_TO_DECEPTION').slice(0, 64);

    return NextResponse.json({
      success: true,
      mode: 'edge-simulation',
      timestamp: new Date().toISOString(),
      action,
      targetPid: pid,
      bpfLsmHook: 'bpf_lsm_file_open',
      containmentVerdict: 'SUCCESS_SHUNTED',
      deceptionTarget: 'Firecracker-MicroVM-HotPool-01',
      mttrMs: 8.4,
      evidenceHmacSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      message: `PID ${pid} intercepted at kernel boundary and redirected to CoW deception scratchpad.`
    });
  } catch (err: any) {
    return NextResponse.json({ success: false, error: err.message }, { status: 500 });
  }
}
