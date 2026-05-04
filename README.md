# What's AST all about?

The AST (Abstract Syntax Tree) analyizes the code's inner structure and deeper logic, and not only if the "syntax" is right, but it checks the code's hierarchial structure, correctness.

If you're coding and have the option for it, always do an AST-level check, if it's available in your programming language (or write your own for what you want it to audit, if it's not available or there's no existing tool/script for it)... You'll save a lot of time and avoid going down the wrong path or falling into the wrong, lazy habits (often resulting in 'sloppy' code).

So it's a good idea to at least check every source file with it to make sure they comply with safe coding standards and practices. It's similar to how there are simple syntax checkers, but this is more advanced. It's safer even without a sandbox: since AST only examines the code's structure (rather than executing it), you can (more easily) determine whether it contains malicious code without putting your computer's security at risk.

That being said, it catches only most of the "low-hanging security fruit", which is a solid start, regardless. In the context of Python, think of things like `eval()`, `exec()`, `os.system()`, `dynamic getattr()`, suspicious imports - all those are structural patterns that AST recognizes perfectly. That's one of the main benefits of it. The other is that it enforces - or at the very least suggests - quality standards that can increase your coding to a more professional level. It may not seem like much at first, but complexity caps, nesting limits, missing docstrings/types and architectural anti-patterns get caught before code review.

# The limitations of AST

While AST sounds very great and powerful, but it's not a silver bullet. It cannot see runtime behaviour (as it parses the structure only), so it cannot recognize things like SQL injection in f-strings, race conditions, or logic flaws. These require testing or dynamic analysis. Another way to get around its detection is with indirection and metaprogramming, such as `getattr(module, 'system')`, `compile()`, or heavy code generation, which can bypass the structural checks. Another thing you have to keep in mind is that context matters, so `exec()` could be very dangerous in a web app, but it may be fine in a controlled configuration/environment. This is why the "noqa" exclusion pattern exists, so you can make exceptions as you need, e.g. for false positives - when you really know that it's not an issue there, and it shouldn't warn you about it.

# My AST scripts

Only a Python script for now, but I'll also do one for C, eventually.

## ast_validator.py

This is what I use for my Python files. I only tested this with Python 3, so Python 2 may need adjustments to work. This can be useful to check if the code is obviously unsafe or overly complex. You could layer it with other tools, like `bandit` or `semgrep` for deeper security rule matching, `mypy`, `flake8` or `ruff` for type and style enforcement, `pytest` for runtime validation... But it's also fine on its own if you want to keep it simple.

Remember to tune the thresholds to your requirements, so don't forget to use `--max-complexity` and `--max-nesting` to match your codebase's reality, rather than treating them as absolute rules that could prompt you to rewrite your entire codebase just to satisfy arbitrary thresholds. The default thresholds are optimized for a small codebase. The validator also warns you about non-critical issues (e.g. suspicious imports) separately. Review these contextually.

If the syntax is OK, and security check is clear, the code should work fine...

So why check code complexity too, including the nesting depth and loop nesting? This gives advice for you on what is too complex or nested - what you should consider refactoring or breaking apart to smaller functions or code (helper utilities, multiple modules/files if needed). Is this necessary to do, if it works fine? Not really. But in the long run, it helps to make the code more readable and easier to maintain. Do it now while you still have a good idea how things work, rather than later, when you're struggling to understand the codebase. Will this increase the code length? Most likely. But when you come back to the code in the future, you will likely thank yourself for doing the modularity aspect properly, versus seeing a jumbled mess of 'epic' proportions that can take solid minutes, if not hours to figure out what's actually doing what and how.

Why add docstrings to the functions? If you don't explain what the functions are for, others may have no idea what they do. And you may also forget in the future when you come back to the code. "The code should be self-explanatory" - you might say -, which is a solid assumption, but at least a general, short overview for the function's purpose never hurts - it can be just a few words or a sentence. Is this necessary? No. But good practice. It's a similar story with how it flags you for missing type annotations for functions. Again, this increases clarity, but adds verbosity, so it's understandable if you don't want to do it.
