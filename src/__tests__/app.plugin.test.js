const fs = require('fs');
const path = require('path');
const withRootJailDetect = require('../../app.plugin');

const root = path.join(__dirname, '..', '..');
const SCHEMES = ['cydia', 'sileo', 'zbra', 'filza', 'activator', 'undecimus'];

const schemesOf = (config) => config.ios.infoPlist.LSApplicationQueriesSchemes;

describe('Expo config plugin', () => {
  it('adds every jailbreak scheme to a config without iOS settings', () => {
    const result = withRootJailDetect({ name: 'app', slug: 'app' });

    expect(schemesOf(result)).toEqual(SCHEMES);
    expect(result.name).toBe('app');
  });

  it('keeps existing schemes and other iOS settings, without duplicates', () => {
    const result = withRootJailDetect({
      ios: {
        bundleIdentifier: 'com.example',
        infoPlist: {
          UIFileSharingEnabled: true,
          LSApplicationQueriesSchemes: ['whatsapp', 'cydia'],
        },
      },
    });

    expect(schemesOf(result)).toEqual([
      'whatsapp',
      'cydia',
      ...SCHEMES.slice(1),
    ]);
    expect(result.ios.bundleIdentifier).toBe('com.example');
    expect(result.ios.infoPlist.UIFileSharingEnabled).toBe(true);
  });

  it('gives the same result when applied twice', () => {
    const once = withRootJailDetect({});

    expect(withRootJailDetect(once)).toEqual(once);
  });

  it('does not modify the config it receives', () => {
    const config = {
      ios: { infoPlist: { LSApplicationQueriesSchemes: ['whatsapp'] } },
    };

    withRootJailDetect(config);

    expect(schemesOf(config)).toEqual(['whatsapp']);
  });
});

describe('jailbreak URL schemes stay in sync', () => {
  const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');

  it('matches the schemes probed by the Swift checker', () => {
    const list = read('ios/Constants/SecurityConstants.swift').match(
      /jailbreakURLSchemes: \[String\] = \[([^\]]*)\]/
    )[1];
    const probed = [...list.matchAll(/"(\w+):\/\/"/g)].map((m) => m[1]);

    expect(probed).toEqual(SCHEMES);
  });

  it.each(['example/ios/RootJailDetectExample/Info.plist', 'README.md'])(
    'is declared in %s',
    (file) => {
      const list = read(file).match(
        /<key>LSApplicationQueriesSchemes<\/key>\s*<array>([\s\S]*?)<\/array>/
      );
      const declared = [
        ...(list?.[1] ?? '').matchAll(/<string>(.*?)<\/string>/g),
      ].map((m) => m[1]);

      expect(declared).toEqual(SCHEMES);
    }
  );
});
