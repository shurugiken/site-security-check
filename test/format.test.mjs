import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './fixture.mjs';

test('text and JSON formats use the public command handler', async t => {
  const { main } = await import('../scan.mjs');
  const f = await fixture(t);
  let text = '';
  await main(['example.com', '--format', 'text'], { scanOptions: f, write: value => { text = value; } });
  assert.match(text, /example.com: 10 pass, 0 warn, 0 fail/);
  assert.equal(text.trim().split('\n').length, 11);
  await assert.rejects(main(['example.com', '--format', 'xml']), /Usage/);
});

test('SPF address terms require valid addresses and CIDR bounds', async t => {
  const { main } = await import('../scan.mjs');
  for (const term of ['ip4:not-an-address', 'ip6:not-an-address', 'ip4:' + [192, 0, 2, 1].join('.') + '/33', 'ip6:' + [2001, 'db8', '', 1].join(':') + '/129']) {
    const f = await fixture(t, { records: { 'TXT:example.com': [['v=spf1 ' + term + ' -all']] } });
    let output;
    await main(['example.com', '--format', 'json'], { scanOptions: f, write: value => { output = JSON.parse(value); } });
    assert.equal(output.checks.find(c => c.id === 'spf').status, 'fail', term);
  }
});

test('SPF effective redirect policy cannot allow every sender', async t => {
  const { main } = await import('../scan.mjs');
  const f = await fixture(t, { records: {
    'TXT:example.com': [['v=spf1 redirect=sender.invalid']],
    'TXT:sender.invalid': [['v=spf1 +all']]
  } });
  let output;
  await main(['example.com', '--format', 'json'], { scanOptions: f, write: value => { output = JSON.parse(value); } });
  assert.equal(output.checks.find(c => c.id === 'spf').status, 'fail');
});

test('DKIM rejects non-key data instead of reporting a usable public key', async t => {
  const { main } = await import('../scan.mjs');
  for (const data of ['not-a-key', 'QUJD']) {
    const f = await fixture(t, { records: { 'TXT:google._domainkey.example.com': [['v=DKIM1; k=rsa; p=' + data]] } });
    let output;
    await main(['example.com', '--format', 'json'], { scanOptions: f, write: value => { output = JSON.parse(value); } });
    const check = output.checks.find(c => c.id === 'dkim');
    assert.equal(check.status, 'warn');
    assert.equal(check.evidence.answers.find(answer => answer.selector === 'google').keys[0].valid, false);
  }
});
