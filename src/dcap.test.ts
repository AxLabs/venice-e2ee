import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createDcapVerifier } from './dcap.js';

// A real TDX quote and its Intel collateral, from the sample/ directory of
// https://github.com/Phala-Network/dcap-qvl (Apache-2.0).
const quote = new Uint8Array(readFileSync(new URL('./fixtures/tdx_quote', import.meta.url)));
const sample: Record<string, string> = JSON.parse(
  readFileSync(new URL('./fixtures/tdx_quote_collateral.json', import.meta.url), 'utf8')
);
/** Inside the validity window of every part of the sample collateral. */
const SAMPLE_TIME = new Date('2025-06-27T03:06:40Z');

/** An empty revocation list signed by a key that has nothing to do with Intel. */
const FORGED_EMPTY_CRL =
  '3081b93062020101300a06082a8648ce3d04030230223120301e06035504030c175046322041747461636b65722043524c20497373756572170d3235303632363030303030305a170d3235303732363030303030305aa00f300d300b0603551d14040402021000300a06082a8648ce3d040302034700304402204d4fcf9d42f6090bbf64f705f01b5c22caab765a37262006c997c179e47cd72c02205fc43408e1ae5e670502f47d0b49a8cd4d9d85a10c40e40b065dc96096d031ef';

describe('createDcapVerifier', () => {
  let collateral: Record<string, string>;
  let pccs: Server;
  let pccsUrl: string;

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date'], now: SAMPLE_TIME });
    collateral = { ...sample };
    pccs = createServer((req, res) => {
      const path = (req.url ?? '').replace(/^\/(sgx|tdx)\/certification\/v4\//, '');
      const chain = (name: string) => encodeURIComponent(collateral[name]);
      if (path.startsWith('pckcrl')) {
        res.setHeader('SGX-PCK-CRL-Issuer-Chain', chain('pck_crl_issuer_chain'));
        res.end(Buffer.from(collateral.pck_crl, 'hex'));
      } else if (path.startsWith('rootcacrl')) {
        res.end(collateral.root_ca_crl);
      } else if (path.startsWith('tcb')) {
        res.setHeader('TCB-Info-Issuer-Chain', chain('tcb_info_issuer_chain'));
        res.end(`{"tcbInfo":${collateral.tcb_info},"signature":"${collateral.tcb_info_signature}"}`);
      } else if (path.startsWith('qe/identity')) {
        res.setHeader('SGX-Enclave-Identity-Issuer-Chain', chain('qe_identity_issuer_chain'));
        res.end(
          `{"enclaveIdentity":${collateral.qe_identity},"signature":"${collateral.qe_identity_signature}"}`
        );
      } else {
        res.statusCode = 404;
        res.end();
      }
    });
    await new Promise<void>((resolve) => pccs.listen(0, '127.0.0.1', resolve));
    pccsUrl = `http://127.0.0.1:${(pccs.address() as AddressInfo).port}`;
  });

  afterEach(async () => {
    vi.useRealTimers();
    pccs.closeAllConnections();
    await new Promise((resolve) => pccs.close(resolve));
  });

  it('accepts a genuine quote', async () => {
    await expect(createDcapVerifier(pccsUrl)(quote)).resolves.toEqual({
      status: 'UpToDate',
      advisoryIds: [],
    });
  });

  it('rejects a quote that was altered after signing', async () => {
    const altered = quote.slice();
    altered[600] ^= 0x01; // inside REPORTDATA
    await expect(createDcapVerifier(pccsUrl)(altered)).rejects.toThrow(/signature is invalid/);
  });

  // GHSA-2cjj-h43h-m6xj: @phala/dcap-qvl up to 0.5.2 accepted all three.
  it('rejects a revocation list that Intel did not sign', async () => {
    collateral.pck_crl = FORGED_EMPTY_CRL;
    await expect(createDcapVerifier(pccsUrl)(quote)).rejects.toThrow(/CRL/);
  });

  it.each(['pck_crl', 'root_ca_crl'])('rejects %s with a broken signature', async (name) => {
    const crl = Buffer.from(collateral[name], 'hex');
    crl[crl.length - 1] ^= 0x01;
    collateral[name] = crl.toString('hex');
    await expect(createDcapVerifier(pccsUrl)(quote)).rejects.toThrow(/CRL/);
  });

  it('rejects expired collateral', async () => {
    vi.setSystemTime(new Date('2025-09-01T00:00:00Z'));
    await expect(createDcapVerifier(pccsUrl)(quote)).rejects.toThrow(/expired/);
  });
});
