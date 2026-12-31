/**
 * Expo config plugin. Declares the jailbreak URL schemes in `LSApplicationQueriesSchemes`;
 * without them iOS makes `canOpenURL` return `false` and the URL-scheme check finds nothing.
 *
 * Keep the list in sync with `jailbreakURLSchemes` in ios/Constants/SecurityConstants.swift.
 */
const JAILBREAK_SCHEMES = [
  'cydia',
  'sileo',
  'zbra',
  'filza',
  'activator',
  'undecimus',
];

module.exports = function withRootJailDetect(config) {
  const infoPlist = config.ios?.infoPlist ?? {};
  const existing = infoPlist.LSApplicationQueriesSchemes ?? [];

  return {
    ...config,
    ios: {
      ...config.ios,
      infoPlist: {
        ...infoPlist,
        LSApplicationQueriesSchemes: [
          ...new Set([...existing, ...JAILBREAK_SCHEMES]),
        ],
      },
    },
  };
};
