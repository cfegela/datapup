/**
 * Consolidated Cloudflare GraphQL Analytics queries, ABR sampling compensation,
 * and schema window limit guardrails (datapup-plan.txt Sections 4 & 6).
 */

export interface DatasetLimits {
  notOlderThanSec: number;
  maxDurationSec: number;
}

export const DEFAULT_FAST_LIMITS: DatasetLimits = {
  notOlderThanSec: 24 * 3600,
  maxDurationSec: 3600,
};

export const DEFAULT_SLOW_LIMITS: DatasetLimits = {
  notOlderThanSec: 7 * 24 * 3600,
  maxDurationSec: 24 * 3600,
};

/** Cloudflare GraphQL limits `zones(filter: { zoneTag_in: [...] })` to 10 zones per query. */
export const MAX_ZONES_PER_GRAPHQL_QUERY = 10;

export function clampWindowToLimits(
  startSec: number,
  endSec: number,
  limits: DatasetLimits,
  nowSec = Math.floor(Date.now() / 1000)
): { startIso: string; endIso: string; startSec: number; endSec: number } {
  const safeEnd = Math.min(endSec, nowSec);
  const earliestAllowed = nowSec - limits.notOlderThanSec;
  let safeStart = Math.max(startSec, earliestAllowed);
  if (safeEnd - safeStart > limits.maxDurationSec) {
    safeStart = safeEnd - limits.maxDurationSec;
  }
  if (safeStart >= safeEnd) {
    safeStart = safeEnd - 60;
  }
  return {
    startSec: safeStart,
    endSec: safeEnd,
    startIso: new Date(safeStart * 1000).toISOString(),
    endIso: new Date(safeEnd * 1000).toISOString(),
  };
}

/**
 * Adaptive Bit Rate (ABR) sampling compensation:
 * Scales count/sum metrics by `sampleInterval` when Cloudflare ABR sampling
 * is active (`sampleInterval > 1`). Never apply to percentile/quantile values.
 */
export function applyAbrScaling(rawValue: number, sampleInterval?: number | null): number {
  const factor =
    typeof sampleInterval === 'number' && Number.isFinite(sampleInterval) && sampleInterval > 1
      ? sampleInterval
      : 1;
  return rawValue * factor;
}

export const R2_CLASS_A_ACTIONS = new Set([
  'ListBuckets',
  'PutBucket',
  'ListObjects',
  'ListObjectsV2',
  'PutObject',
  'CopyObject',
  'CompleteMultipartUpload',
  'CreateMultipartUpload',
  'LifecycleStorageTierTransition',
  'ListMultipartUploads',
  'UploadPart',
  'UploadPartCopy',
  'ListParts',
  'PutBucketEncryption',
  'PutBucketCors',
  'PutBucketLifecycleConfiguration',
]);

export const R2_CLASS_B_ACTIONS = new Set([
  'HeadBucket',
  'HeadObject',
  'GetObject',
  'UsageSummary',
  'GetBucketEncryption',
  'GetBucketLocation',
  'GetBucketCors',
  'GetBucketLifecycleConfiguration',
]);

export function classifyR2Action(actionType: string): 'class_a' | 'class_b' | 'free' {
  if (R2_CLASS_A_ACTIONS.has(actionType)) return 'class_a';
  if (R2_CLASS_B_ACTIONS.has(actionType)) return 'class_b';
  if (/delete|abort/i.test(actionType)) return 'free';
  return 'class_a';
}

// ---------------------------------------------------------------------------
// Fast Poller Dataset Fragments (composed dynamically so accounts only query
// datasets for resources they actually have, and can isolate failures).
// ---------------------------------------------------------------------------

export const FAST_FRAGMENTS = {
  workers: `
      workersInvocationsAdaptive(
        limit: 5000
        filter: { datetime_geq: $start, datetime_lt: $end }
      ) {
        dimensions {
          scriptName
          datetimeMinute
        }
        sum {
          requests
          errors
          subrequests
        }
        quantiles {
          cpuTimeP50
          cpuTimeP99
          wallTimeP50
          wallTimeP99
        }
        avg {
          sampleInterval
        }
      }`,
  d1: `
      d1AnalyticsAdaptiveGroups(
        limit: 5000
        filter: { datetimeMinute_geq: $start, datetimeMinute_lt: $end }
      ) {
        dimensions {
          databaseId
          datetimeMinute
        }
        sum {
          readQueries
          writeQueries
          rowsRead
          rowsWritten
        }
        quantiles {
          queryBatchTimeMsP90
        }
      }`,
  doInvocations: `
      durableObjectsInvocationsAdaptiveGroups(
        limit: 5000
        filter: { datetimeMinute_geq: $start, datetimeMinute_lt: $end }
      ) {
        dimensions {
          namespaceId
          datetimeMinute
        }
        sum {
          requests
          errors
        }
      }`,
  doMemory: `
      durableObjectsPeriodicGroups(
        limit: 5000
        filter: { datetimeMinute_geq: $start, datetimeMinute_lt: $end }
      ) {
        dimensions {
          namespaceId
          datetimeMinute
        }
        quantiles {
          memoryUsageBytesP50
          memoryUsageBytesP95
          memoryUsageBytesP99
          memoryUsageBytesP999
        }
      }`,
  ai: `
      aiInferenceAdaptiveGroups(
        limit: 5000
        filter: { datetime_geq: $start, datetime_lt: $end }
      ) {
        dimensions {
          modelId
          datetimeMinute
        }
        count
        sum {
          totalNeurons
        }
      }`,
} as const;

export type FastDatasetKey = keyof typeof FAST_FRAGMENTS;

export function buildFastAccountPollQuery(datasets: FastDatasetKey[]): string {
  const body = datasets.map((k) => FAST_FRAGMENTS[k]).join('\n');
  return `
query DatapupFastPoll($accountTag: string!, $start: Time!, $end: Time!) {
  viewer {
    accounts(filter: { accountTag: $accountTag }) {
${body}
    }
  }
}
`;
}

/**
 * Zone HTTP Edge Telemetry query (status codes 2xx/3xx/4xx/5xx, 404 tracking
 * for Static Assets, and cache hits). Callers MUST chunk `$zoneTags` to at
 * most `MAX_ZONES_PER_GRAPHQL_QUERY` (10) per request.
 */
export const FAST_ZONES_POLL_QUERY = `
query DatapupFastZonesPoll($zoneTags: [string!]!, $start: Time!, $end: Time!) {
  viewer {
    zones(filter: { zoneTag_in: $zoneTags }) {
      zoneTag
      httpRequestsAdaptiveGroups(
        limit: 5000
        filter: { datetime_geq: $start, datetime_lt: $end }
      ) {
        dimensions {
          datetimeMinute
          edgeResponseStatus
          cacheStatus
        }
        count
        avg {
          sampleInterval
        }
      }
    }
  }
}
`;

// ---------------------------------------------------------------------------
// Slow Poller Dataset Fragments
// ---------------------------------------------------------------------------

export const SLOW_FRAGMENTS = {
  d1Storage: `
      d1StorageAdaptiveGroups(
        limit: 1000
        filter: { date_geq: $startDate, date_leq: $endDate }
      ) {
        dimensions {
          databaseId
          date
        }
        max {
          databaseSizeBytes
        }
      }`,
  d1Queries: `
      d1QueriesAdaptiveGroups(
        limit: 100
        orderBy: [sum_rowsRead_DESC]
        filter: { datetimeMinute_geq: $start, datetimeMinute_lt: $end }
      ) {
        dimensions {
          databaseId
          query
        }
        count
        sum {
          rowsRead
          rowsWritten
        }
        avg {
          queryBatchTimeMs
        }
        max {
          queryBatchTimeMs
        }
      }`,
  r2Ops: `
      r2OperationsAdaptiveGroups(
        limit: 5000
        filter: { datetimeFifteenMinutes_geq: $start, datetimeFifteenMinutes_lt: $end }
      ) {
        dimensions {
          bucketName
          actionType
          datetimeFifteenMinutes
        }
        sum {
          requests
        }
      }`,
  r2Storage: `
      r2StorageAdaptiveGroups(
        limit: 1000
        filter: { datetimeFifteenMinutes_geq: $start, datetimeFifteenMinutes_lt: $end }
      ) {
        dimensions {
          bucketName
          datetimeFifteenMinutes
        }
        max {
          payloadSize
          objectCount
        }
      }`,
  r2Bandwidth: `
      r2BandwidthUsageAdaptiveGroups(
        limit: 1000
        filter: { datetimeFifteenMinutes_geq: $start, datetimeFifteenMinutes_lt: $end }
      ) {
        dimensions {
          bucketName
          datetimeFifteenMinutes
        }
        sum {
          uploadBytes
          downloadBytes
        }
      }`,
  doStorage: `
      durableObjectsStorageGroups(
        limit: 1000
        filter: { date_geq: $startDate, date_leq: $endDate }
      ) {
        dimensions {
          namespaceId
          date
        }
        max {
          storedBytes
        }
      }`,
} as const;

export type SlowDatasetKey = keyof typeof SLOW_FRAGMENTS;

export function buildSlowAccountPollQuery(datasets: SlowDatasetKey[]): string {
  const needsTime = datasets.some((k) => k !== 'd1Storage' && k !== 'doStorage');
  const needsDate = datasets.some((k) => k === 'd1Storage' || k === 'doStorage');
  const varDecls = ['$accountTag: string!'];
  if (needsTime) varDecls.push('$start: Time!', '$end: Time!');
  if (needsDate) varDecls.push('$startDate: Date!', '$endDate: Date!');
  const body = datasets.map((k) => SLOW_FRAGMENTS[k]).join('\n');
  return `
query DatapupSlowPoll(${varDecls.join(', ')}) {
  viewer {
    accounts(filter: { accountTag: $accountTag }) {
${body}
    }
  }
}
`;
}
