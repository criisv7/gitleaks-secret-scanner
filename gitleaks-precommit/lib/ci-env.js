"use strict";

const fs = require("fs");

const { ZERO_SHA } = require("./constants");

const nonEmpty = (v) => (typeof v === "string" && v.trim() && !ZERO_SHA.test(v.trim()) ? v.trim() : null);

const readEvent = (env) => {
  try {
    return env.GITHUB_EVENT_PATH ? JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8")) : {};
  } catch {
    return {};
  }
};

const stripRefsHeads = (ref) => (ref ? ref.replace(/^refs\/heads\//, "") : ref);

/**
 * Works out the commit range a CI pipeline should scan.
 * `base` is a sha, or `baseRef` a branch to resolve via origin/<branch>.
 * @returns {{provider: string, base: string|null, baseRef: string|null, head: string|null, kind: string}}
 */
const detectCi = ({ base, head } = {}, env = process.env) => {
  const explicitBase = nonEmpty(base) || nonEmpty(env.BASE_SHA);
  const explicitHead = nonEmpty(head) || nonEmpty(env.HEAD_SHA);

  let detected = { provider: "unknown", base: null, baseRef: null, head: null, kind: "unknown" };

  if (env.GITHUB_ACTIONS === "true") {
    const event = readEvent(env);
    const pr = event.pull_request;
    if (pr) {
      const prBase = nonEmpty(pr.base && pr.base.sha);
      const prHead = nonEmpty(pr.head && pr.head.sha);
      const sha = nonEmpty(env.GITHUB_SHA);
      // pull_request_target (and similar) runs on the base branch: GITHUB_SHA is the base, so scan the PR head instead.
      const useHead = env.GITHUB_EVENT_NAME === "pull_request_target" || (sha && sha === prBase);
      detected = { provider: "github", kind: "pull_request", base: prBase, baseRef: null, head: (useHead && prHead) || sha || prHead };
    } else {
      const defaultBranch = event.repository && event.repository.default_branch;
      detected = {
        provider: "github",
        kind: "push",
        base: nonEmpty(event.before),
        baseRef: nonEmpty(event.before) ? null : defaultBranch || null,
        head: nonEmpty(env.GITHUB_SHA) || nonEmpty(event.after),
      };
    }
  } else if (env.GITLAB_CI === "true") {
    if (nonEmpty(env.CI_MERGE_REQUEST_DIFF_BASE_SHA)) {
      detected = { provider: "gitlab", kind: "merge_request", base: env.CI_MERGE_REQUEST_DIFF_BASE_SHA, baseRef: null, head: nonEmpty(env.CI_COMMIT_SHA) };
    } else {
      detected = {
        provider: "gitlab",
        kind: "push",
        base: nonEmpty(env.CI_COMMIT_BEFORE_SHA),
        baseRef: nonEmpty(env.CI_COMMIT_BEFORE_SHA) ? null : env.CI_MERGE_REQUEST_TARGET_BRANCH_NAME || env.CI_DEFAULT_BRANCH || null,
        head: nonEmpty(env.CI_COMMIT_SHA),
      };
    }
  } else if (env.BITBUCKET_BUILD_NUMBER) {
    detected = { provider: "bitbucket", kind: env.BITBUCKET_PR_ID ? "pull_request" : "push", base: null, baseRef: env.BITBUCKET_PR_DESTINATION_BRANCH || null, head: nonEmpty(env.BITBUCKET_COMMIT) };
  } else if (env.TF_BUILD === "True" || env.TF_BUILD === "true") {
    detected = {
      provider: "azure",
      kind: env.SYSTEM_PULLREQUEST_TARGETBRANCH ? "pull_request" : "push",
      base: null,
      baseRef: stripRefsHeads(env.SYSTEM_PULLREQUEST_TARGETBRANCH) || null,
      head: nonEmpty(env.BUILD_SOURCEVERSION),
    };
  } else if (env.JENKINS_URL) {
    detected = { provider: "jenkins", kind: env.CHANGE_TARGET ? "pull_request" : "push", base: nonEmpty(env.GIT_PREVIOUS_SUCCESSFUL_COMMIT), baseRef: env.CHANGE_TARGET || null, head: nonEmpty(env.GIT_COMMIT) };
    if (env.CHANGE_TARGET) detected.base = null;
  }

  if (explicitBase || explicitHead) {
    return {
      provider: explicitBase ? "explicit" : detected.provider,
      kind: explicitBase ? "explicit" : detected.kind,
      base: explicitBase || detected.base,
      baseRef: explicitBase ? null : detected.baseRef,
      head: explicitHead || detected.head,
    };
  }
  return detected;
};

module.exports = { detectCi };
