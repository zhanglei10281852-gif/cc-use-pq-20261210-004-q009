import { pathToFileURL } from 'node:url';
import { analyzeBundle } from './case/analysis.js';
import { auditHandover } from './case/audit.js';
import { CaseStore, verifyPacketFile } from './case/store.js';
import { auditSideCredential } from './side/audit.js';
import { issueSideCredential } from './side/issue.js';
import { verifySideCredentialFile } from './side/credential.js';
import {
  auditJointCredential,
  issueJointCredential,
  linkJointCredentials,
  previewJointCorrelation,
  verifyJointCredentialFile,
} from './joint/review.js';

const USAGE = [
  '用法',
  '  charge-trace ingest <案件库> <采集包目录>',
  '  charge-trace inspect <案件库> <案件标识>',
  '  charge-trace decide <案件库> <案件标识> <预期版本> <请求标识> <停机序号> <复核人> <accept|hold> <说明>',
  '  charge-trace export <案件库> <案件标识> <移交包路径>',
  '  charge-trace verify <移交包路径> [预期摘要]',
  '  charge-trace audit <移交包路径> <采集包目录> [预期摘要]',
  '  charge-trace side-issue <案件库> <案件标识> <本侧凭证路径> <main|guard> <设备标识> <维护批次标识> [签发人] [说明]',
  '  charge-trace side-verify <本侧凭证路径> [预期摘要]',
  '  charge-trace side-audit <本侧凭证路径> <采集包目录> [预期摘要]',
  '  charge-trace joint-correlate <本侧凭证路径...> [--tolerance <毫秒>]',
  '  charge-trace joint-issue <联合凭证路径> <本侧凭证路径...> [--tolerance <毫秒>] [--reviewer <复核人>] [--note <说明>]',
  '  charge-trace joint-verify <联合凭证路径> [预期摘要]',
  '  charge-trace joint-link <联合凭证路径> <本侧凭证路径...> [--expected <摘要>]',
  '  charge-trace joint-audit <联合凭证路径> <采集包目录...> [--expected <摘要>]',
].join('\n');

class UsageError extends Error {}

function ordinal(text, minimum, name) {
  const value = Number(text);
  if (!/^\d+$/.test(text) || !Number.isSafeInteger(value) || value < minimum) {
    throw new Error(`${name}必须为有效整数`);
  }
  return value;
}

function parseOptions(args, valueFlags = []) {
  const positional = [];
  const options = {};
  const valueNames = new Set(valueFlags);
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    const equals = /^--([a-z][a-z0-9-]*)=(.*)$/.exec(arg);
    if (equals) {
      if (!valueNames.has(equals[1])) {
        throw new UsageError(`未知选项 --${equals[1]}`);
      }
      options[equals[1]] = equals[2];
      continue;
    }
    if (arg.startsWith('--') && arg.length > 2) {
      const name = arg.slice(2);
      if (!valueNames.has(name)) {
        throw new UsageError(`未知选项 ${arg}`);
      }
      const value = args[index + 1];
      if (value === undefined || value.startsWith('--')) {
        throw new UsageError(`选项 ${arg} 缺少值`);
      }
      options[name] = value;
      index += 1;
      continue;
    }
    positional.push(arg);
  }
  return { positional, options };
}

function toleranceOption(options) {
  return options.tolerance === undefined ? undefined : ordinal(options.tolerance, 1, '关联容差');
}

const operations = {
  ingest: {
    parameters: [2],
    async run([root, bundle]) {
      const analysis = await analyzeBundle(bundle);
      const store = new CaseStore(root);
      return store.register(analysis);
    },
  },
  inspect: {
    parameters: [2],
    run: ([root, id]) => new CaseStore(root).inspect(id),
  },
  decide: {
    parameters: [8],
    run([root, caseId, revision, id, incident, operator, action, note]) {
      const store = new CaseStore(root);
      return store.decide(caseId, ordinal(revision, 0, '版本'), {
        id,
        incident: ordinal(incident, 1, '停机序号'),
        operator,
        action,
        note,
      });
    },
  },
  export: {
    parameters: [3],
    run: ([root, id, destination]) => new CaseStore(root).export(id, destination),
  },
  audit: {
    parameters: [2, 3],
    run: ([packet, bundle, expected]) => auditHandover(packet, bundle, expected),
  },
  verify: {
    parameters: [1, 2],
    run: ([packet, expected]) => verifyPacketFile(packet, expected),
  },
  'side-issue': {
    parameters: [6, 7, 8],
    run([root, caseId, destination, side, deviceId, episodeId, issuer, note]) {
      return issueSideCredential({
        root,
        caseId,
        destination,
        side,
        deviceId,
        episodeId,
        issuer,
        note,
      });
    },
  },
  'side-verify': {
    parameters: [1, 2],
    run: ([credential, expected]) => verifySideCredentialFile(credential, expected),
  },
  'side-audit': {
    parameters: [2, 3],
    run: ([credential, bundle, expected]) => auditSideCredential(credential, bundle, expected),
  },
  'joint-correlate': {
    parse(args) {
      const { positional, options } = parseOptions(args, ['tolerance']);
      if (positional.length < 2) {
        throw new UsageError('joint-correlate 至少需要主控制与保护侧两份本侧凭证路径');
      }
      return { paths: positional, tolerance: toleranceOption(options) };
    },
    run: ({ paths, tolerance }) => previewJointCorrelation(paths, tolerance),
  },
  'joint-issue': {
    parse(args) {
      const { positional, options } = parseOptions(args, ['tolerance', 'reviewer', 'note']);
      if (positional.length < 3) {
        throw new UsageError('joint-issue 需要 <联合凭证路径> 以及至少两份 <本侧凭证路径>');
      }
      const [destination, ...credentialPaths] = positional;
      return {
        destination,
        credentialPaths,
        toleranceMs: toleranceOption(options),
        reviewer: options.reviewer,
        note: options.note,
      };
    },
    run: (request) => issueJointCredential(request),
  },
  'joint-verify': {
    parameters: [1, 2],
    run: ([packet, expected]) => verifyJointCredentialFile(packet, expected),
  },
  'joint-link': {
    parse(args) {
      const { positional, options } = parseOptions(args, ['expected']);
      if (positional.length < 2) {
        throw new UsageError('joint-link 需要 <联合凭证路径> 以及至少一个 <本侧凭证路径>');
      }
      const [packet, ...credentials] = positional;
      return { packet, credentials, expected: options.expected };
    },
    run: ({ packet, credentials, expected }) =>
      linkJointCredentials(packet, credentials, expected),
  },
  'joint-audit': {
    parse(args) {
      const { positional, options } = parseOptions(args, ['expected']);
      if (positional.length < 2) {
        throw new UsageError('joint-audit 需要 <联合凭证路径> 以及至少一个 <采集包目录>');
      }
      const [packet, ...bundles] = positional;
      return { packet, bundles, expected: options.expected };
    },
    run: ({ packet, bundles, expected }) => auditJointCredential(packet, bundles, expected),
  },
};

export async function main(argv, stdout = process.stdout, stderr = process.stderr) {
  const [command, ...arguments_] = argv;
  if (command === '--help' && !arguments_.length) {
    stdout.write(USAGE + '\n');
    return 0;
  }
  const operation = Object.hasOwn(operations, command) && operations[command];
  if (!operation) {
    stderr.write(USAGE + '\n');
    return 2;
  }
  let params;
  try {
    if (operation.parse) {
      params = operation.parse(arguments_);
    } else {
      if (!operation.parameters.includes(arguments_.length)) {
        throw new UsageError('参数数量与命令契约不符');
      }
      params = arguments_;
    }
  } catch (error) {
    stderr.write(`${error.message}\n${USAGE}\n`);
    return 2;
  }
  try {
    const outcome = await operation.run(params);
    stdout.write(JSON.stringify(outcome, null, 2) + '\n');
    return 0;
  } catch (error) {
    stderr.write(`操作失败：${error.message}\n`);
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await main(process.argv.slice(2));
}
