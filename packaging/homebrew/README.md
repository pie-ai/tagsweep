# Homebrew packaging

`tagsweep.rb.in` is the formula template. The release workflow substitutes
`@VERSION@` and the four `@…_SHA@` checksums and pushes the result to
`pie-ai/homebrew-tagsweep` as `Formula/tagsweep.rb`.

The formula installs a prebuilt binary rather than building from source.
