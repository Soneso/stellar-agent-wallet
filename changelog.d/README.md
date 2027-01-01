# Changelog entries

Add an entry when something changes for a user of the wallet or for a developer who uses the crates. Tests, CI, comments, and contributor or maintainer docs need none.

Create one new file per entry, named `<topic>.<category>.md`. The topic has only lowercase letters, digits, and hyphens. The category is `added`, `changed`, `deprecated`, `removed`, `fixed`, or `security`. If the name is taken, choose another topic.

The file holds one list item of one or two sentences: what is different, and what the reader has to do, if anything. For example, `account-timeouts.fixed.md`:

```markdown
- An account lookup retries once after a network timeout. Scripts no longer need their own retry. Thanks to @<login>.
```

End with `Thanks to @<login>.` and the GitHub login of the author, unless the author is a maintainer. Start continuation lines with two spaces. Headings and other text outside the item are invalid.

Check it with `python3 .github/scripts/changelog.py check`.
