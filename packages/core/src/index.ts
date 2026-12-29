export * from './types';
export * from './errors';
export * from './scanners';
export * from './utils/file-utils';
export * from './utils/content-source';
export {
  SNIFF_BYTES,
  BINARY_FAMILIES,
  BINARY_TYPES,
  binaryCandidate,
  confirmsBinary,
  isControlByte,
  isLfsPointer,
  BARE_RUN_SIGNATURES,
  confirmsBareRun,
  type BinaryFamily,
  type BinaryTypeRow,
  type Signature,
  type SignaturePart,
} from './utils/binary-type';
export {
  MIN_RUN,
  GROUP_MIN,
  GROUP_LISTED,
  LONG_LINE,
  MEDIA_TYPE_ROWS,
  dataShape,
  encodedPayloadDemotion,
  groupSlot,
  runAround,
  type DataShape,
} from './utils/data-shape';
export {
  THREAD_CPU_STABLE_NODE,
  defaultScanClock,
  threadCpuClockUsable,
  timeSpan,
  type ClockMeasure,
  type ScanClock,
} from './utils/scan-clock';
export * from './utils/git-env';
export { climbsOut } from './utils/dot-dot';
export * from './utils/read-no-follow';
export { BlobBatchReader, batchCheckBlobs, type BlobCheck } from './utils/blob-reader';
export { decodeTextBuffer, decodeDiskCopy, mappedWorktreeEncodings, type DecodedDiskCopy } from './utils/text-decode';
export * from './config';
export * from './config-validate';
export * from './baseline';
export {
  TrustBaseError,
  loadTrustedControls,
  assertTrustBaseResolvable,
  listHeadTreeFiles,
  listHeadTreeBlobs,
  HEAD_TREE_LISTING_MAX_BYTES,
  readFileAtRef,
  isRegularFileMode,
  repositoryLabel,
  CONFIG_PROPOSAL_LINE,
  BASELINE_PROPOSAL_LINE,
  CONFIG_ADDED_LINE,
  BASELINE_ADDED_LINE,
  ATTRIBUTES_PROPOSAL_LINE,
  ATTRIBUTES_NOTE_LINE,
  type ControlFile,
  type ControlShapeChange,
  type TrustedControls,
} from './trust-base';
export {
  fingerprintForMatch,
  contentFingerprintForMatch,
  contentFingerprint,
  legacyContentFingerprintForMatch,
  primeContentFingerprints,
  contentRelPath,
  rootPositionalFingerprint,
} from './match-fingerprint';
export {
  CONTENT_FINGERPRINT_TAG,
  CONTENT_FINGERPRINT_SCRYPT,
  CONTENT_KEY_DERIVATION_CAP,
  ContentKeyRun,
  FILE_DIGEST_TAG,
  fileDigestV2,
  legacyFileDigestSha256,
} from './value-digest';
export * from './scan-output';
export * from './diagnostics';
export { shannonEntropy, DEFAULT_ENTROPY_THRESHOLD } from './utils/entropy';
export { isPlaceholderSecret, isNonSecretConnectionString, isSampleJwt, isRedactedTemplateValue, isEnvVarNameToken, isCodeIdentifierReference, isPasswordHash, isPemHeaderWithoutBody, isSequentialRunPlaceholder, SEQUENTIAL_RUN_COVERAGE_THRESHOLD } from './utils/placeholder';
export {
  getGitStagedFilePaths,
  getGitStagedEntries,
  parseStagedRaw,
  type StagedEntry,
  readGitIndexFile,
  readGitIndexBytes,
  isInsideGitWorkTree,
  getGitWorkTreeRoot,
} from './utils/git-utils';
export {
  validateRegexSafety,
  validateRegexLength,
  mapRegexSafetyReasonToDiagnosticCode,
  mapPatternRejectionReasonToDiagnosticCode,
  REGEX_REASON_TO_DIAGNOSTIC_CODE,
  REGEX_MAX_LENGTH,
  REGEX_MAX_QUANTIFIERS,
} from './utils/regex-safety';

export {
  scanTextFileAsync,
  scanTextFileSync,
  MAX_SCAN_FILE_BYTES,
  FileTooLargeError,
} from './utils/scan-file';
export { applyPathAwareSeverity, isTestFilePath, isTestContextPath, isLocalePath } from './utils/path-severity';
export { findInlineTestRegions, isInsideInlineTestRegion } from './utils/inline-test-context';
export type { InlineTestRegion, InlineTestRegionFinder } from './utils/inline-test-context';
export {
  DEFAULT_FAIL_ON,
  FAIL_ON_VALUES,
  isFailOnThreshold,
  meetsFailThreshold,
  countBlockingMatches,
  resolveFailOn,
  type FailOnThreshold,
} from './utils/fail-on';
