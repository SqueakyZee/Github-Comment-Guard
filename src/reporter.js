'use strict';

function escapeMarkdown(text) {
  return String(text).replace(/([\\`*_[\]{}()#.!|<>])/g, '\\$1');
}

function buildReport(report, customTemplate) {
  let out = '';
  if (customTemplate) {
    const map = {
      title: report.title,
      repo: report.repo,
      author: report.author,
      authorUrl: report.authorUrl,
      commentUrl: report.commentUrl,
      level: report.level,
      score: String(report.score),
      assessment: report.assessment || '',
      hits: report.hits
    };
    out = customTemplate.replace(/\{\{(\w+)\}\}/g, (value, key) => {
      if (key === 'hits') {
        return report.hits
          .map((h) => `- ${h.description} (${h.rule}, ${h.severity})`)
          .join('\n');
      }
      return map[key] !== undefined ? String(map[key]) : '';
    });
  } else {
    out = `# :shield: GitHub Comment Guard — ${report.title}\n\n`;
    out += `| | |\n|---|---|\n`;
    out += `| **Repo** | \`${report.repo}\` |\n`;
    out += `| **Author** | @${escapeMarkdown(report.author)} |\n`;
    out += `| **Level** | ${report.level} (score ${report.score}) |\n`;
    if (report.assessment) out += `| **Score details** | ${escapeMarkdown(report.assessment)} |\n`;
    out += `| **Comment** | ${report.commentUrl} |\n\n`;
    out += `## Flagged patterns\n\n`;
    for (const hit of report.hits) {
      out += `- **${escapeMarkdown(hit.description || hit.rule)}** \`${hit.rule}\` · ${hit.severity}`;
      if (hit.snippet) out += `\n  > ${escapeMarkdown(hit.snippet)}`;
      out += '\n';
    }
    out += `\n> Auto-moderated by [GitHub Comment Guard](https://github.com/SqueakyZee/Github-Comment-Guard). Review and adjust rules as needed.\n`;
  }
  if (report.commentId) {
    out += `\n<!-- comment-guard-ref: ${report.commentId} -->\n`;
  }
  return out;
}

module.exports = {
  escapeMarkdown,
  buildReport
};
