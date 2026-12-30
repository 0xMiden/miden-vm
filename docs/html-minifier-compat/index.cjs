exports.minify = async (html, options) => {
  const { minify } = await import("html-minifier");
  const {
    sortClassName,
    removeScriptTypeAttributes,
    removeStyleLinkTypeAttributes,
    ...currentOptions
  } = options ?? {};
  for (const [name, value] of Object.entries({
    sortClassName,
    removeScriptTypeAttributes,
    removeStyleLinkTypeAttributes,
  })) {
    if (value !== undefined && typeof value !== "boolean") {
      throw new TypeError(`${name} must be a boolean, received ${typeof value} ${String(value)}`);
    }
  }
  if (Boolean(removeScriptTypeAttributes) !== Boolean(removeStyleLinkTypeAttributes)) {
    throw new Error(
      `removeScriptTypeAttributes=${String(removeScriptTypeAttributes)} and removeStyleLinkTypeAttributes=${String(removeStyleLinkTypeAttributes)} must be enabled together`,
    );
  }
  if (sortClassName !== undefined) currentOptions.sortClassNames = sortClassName;
  if (removeScriptTypeAttributes && removeStyleLinkTypeAttributes) {
    currentOptions.removeDefaultTypeAttributes = true;
  }
  return minify(html, currentOptions);
};
