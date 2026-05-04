#!/usr/bin/env python3
"""
AST Validator - Professional Static Analysis Tool for Python Code

A comprehensive static analysis tool that performs:
- Syntax validation using ast.parse()
- Security filtering (eval, exec, os.system detection)
- Structural analysis (functions, type hints, docstrings, complexity)
- Recursive file/directory processing

Usage:
    python ast_validator.py <file_or_directory>
    python ast_validator.py --json <file_or_directory>
    python ast_validator.py --max-complexity 15 --max-nesting 5 ./src

Suppressing Warnings:
    You can suppress specific warnings using # noqa comments.
    Example:
        import pickle  # noqa: S301
        eval(x)        # noqa: S307
        dangerous_call() # noqa
"""
import ast
import sys
import json
import argparse
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Any, Union, Set

FuncDefNode = Union[ast.FunctionDef, ast.AsyncFunctionDef]


@dataclass
class ValidationReport:
    """Data class to hold validation results."""
    file_path: str
    syntax_status: str = "OK"
    syntax_errors: List[str] = field(default_factory=list)
    security_status: str = "CLEAR"
    security_issues: List[Dict[str, Any]] = field(default_factory=list)
    structural_status: str = "SUITABLE"
    structural_issues: List[str] = field(default_factory=list)
    complexity_score: float = 0.0
    functions_found: List[str] = field(default_factory=list)
    functions_missing_docs: List[str] = field(default_factory=list)
    functions_missing_types: List[str] = field(default_factory=list)
    max_nesting_depth: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """Convert report to dictionary."""
        return asdict(self)

    def to_text(self) -> str:
        """Convert report to human-readable text."""
        lines = [
            f"\n{'='*60}",
            f"AST Validation Report: {self.file_path}",
            f"{'='*60}",
            f"Syntax status:        [{self.syntax_status}]",
            f"Security check:       [{self.security_status}]",
            f"Structural adequacy:  [{self.structural_status}]",
            f"Complexity score:     {self.complexity_score:.2f}",
            f"Max nesting depth:    {self.max_nesting_depth}",
            f"Functions found:      {len(self.functions_found)}",
        ]
        
        lines.extend(self._format_section("Syntax Errors:", self.syntax_errors))
        lines.extend(self._format_section("Security Issues:", [
            f"Line {i.get('line', '?')} [{i.get('code', '?')}]: {i.get('message', '')}" 
            for i in self.security_issues
        ]))
        lines.extend(self._format_section("Structural Issues:", self.structural_issues))
        lines.extend(self._format_section("Functions missing docstrings:", self.functions_missing_docs))
        lines.extend(self._format_section("Functions missing type annotations:", self.functions_missing_types))
        
        lines.append(f"\n{'='*60}\n")
        return "\n".join(lines)

    def _format_section(self, title: str, items: List[str]) -> List[str]:
        """Helper to format a list of items under a title."""
        if not items:
            return []
        return [f"\n{title}", *[f"  - {item}" for item in items]]


class SecurityVisitor(ast.NodeVisitor):
    """AST visitor to detect dangerous security patterns."""
    DANGEROUS_CALLS = {
        'eval': "Dynamic code execution via eval()",
        'exec': "Dynamic code execution via exec()",
        'compile': "Dynamic code compilation",
        '__import__': "Dynamic importing",
    }
    DANGEROUS_ATTRS = {
        'system': "Direct system command execution via os.system()",
        'popen': "Process execution via os.popen()",
        'spawn': "Process spawning",
        'call': "Subprocess execution",
        'run': "Subprocess execution",
    }
    
    # Bandit-compatible issue codes
    DANGEROUS_CALL_CODES = {'eval': 'S307', 'exec': 'S102', 'compile': 'S001', '__import__': 'S108'}
    DANGEROUS_ATTR_CODES = {'system': 'S605', 'popen': 'S605', 'call': 'S606', 'run': 'S606', 'spawn': 'S606'}
    IMPORT_CODES = {'pickle': 'S301', 'marshal': 'S302', 'ctypes': 'S510', 'socket': 'S809'}

    def __init__(self) -> None:
        """Initialize visitor state."""
        self.issues: List[Dict[str, Any]] = []
        self.has_security_issues = False

    def visit_Call(self, node: ast.Call) -> None:
        """Detect dangerous function calls."""
        self._check_dangerous_call(node)
        self._check_getattr(node)
        self.generic_visit(node)

    def _check_dangerous_call(self, node: ast.Call) -> None:
        """Check for direct calls or dangerous attribute calls."""
        if isinstance(node.func, ast.Name):
            self._handle_name_call(node)
        elif isinstance(node.func, ast.Attribute):
            self._handle_attribute_call(node)

    def _handle_name_call(self, node: ast.Call) -> None:
        """Handle calls via names like eval()."""
        name_node = node.func
        if name_node.id in self.DANGEROUS_CALLS:
            code = self.DANGEROUS_CALL_CODES.get(name_node.id, 'S001')
            self.issues.append({
                'line': node.lineno, 'col': node.col_offset, 'type': 'dangerous_call',
                'name': name_node.id, 'message': self.DANGEROUS_CALLS[name_node.id],
                'code': code,
                'severity': 'CRITICAL'
            })
            self.has_security_issues = True

    def _handle_attribute_call(self, node: ast.Call) -> None:
        """Handle calls via attributes like os.system()."""
        attr_node = node.func
        if attr_node.attr in self.DANGEROUS_ATTRS:
            if isinstance(attr_node.value, ast.Name):
                if attr_node.value.id in ('os', 'subprocess'):
                    # Map specific codes based on attribute
                    code = self.DANGEROUS_ATTR_CODES.get(attr_node.attr, 'S606')
                    self.issues.append({
                        'line': node.lineno, 'col': node.col_offset, 'type': 'dangerous_attr',
                        'name': f"{attr_node.value.id}.{attr_node.attr}",
                        'message': self.DANGEROUS_ATTRS[attr_node.attr],
                        'code': code,
                        'severity': 'CRITICAL'
                    })
                    self.has_security_issues = True

    def _check_getattr(self, node: ast.Call) -> None:
        """Check for dynamic getattr usage."""
        if isinstance(node.func, ast.Name) and node.func.id == 'getattr':
            self.issues.append({
                'line': node.lineno, 'col': node.col_offset, 'type': 'dangerous_pattern',
                'name': 'getattr', 'message': "Dynamic attribute access via getattr() can bypass security",
                'code': 'S010',
                'severity': 'WARNING'
            })

    def visit_Import(self, node: ast.Import) -> None:
        """Detect suspicious imports."""
        for alias in node.names:
            if alias.name in ('ctypes', 'socket', 'pickle', 'marshal'):
                code = self.IMPORT_CODES.get(alias.name, 'S400')
                self.issues.append({
                    'line': node.lineno, 'col': node.col_offset, 'type': 'suspicious_import',
                    'name': alias.name, 'message': f"Potentially dangerous import: {alias.name}",
                    'code': code,
                    'severity': 'WARNING'
                })
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """Detect suspicious from-imports."""
        if not node.module:
            return

        # Check module level (e.g., from pickle import loads)
        # NOTE: We flag the entire module rather than individual names.
        # Modules like pickle/marshal are narrow-scope and inherently risky,
        # so defense-in-depth warrants warning on any import from them.
        if node.module in self.IMPORT_CODES:
            code = self.IMPORT_CODES[node.module]
            self.issues.append({
                'line': node.lineno, 'col': node.col_offset, 'type': 'suspicious_import',
                'name': node.module, 'message': f"Potentially dangerous import: {node.module}",
                'code': code, 'severity': 'WARNING'
            })
        # Check specific imports (e.g., from os import system)
        elif node.module in ('os', 'subprocess'):
            self._check_os_subprocess_imports(node)
            
        self.generic_visit(node)

    def _check_os_subprocess_imports(self, node: ast.ImportFrom) -> None:
        """Check for dangerous os/subprocess sub-imports."""
        dangerous = {'system', 'popen', 'Popen', 'call', 'run', 'eval', 'exec'}
        for alias in node.names:
            if alias.name in dangerous:
                code = 'S605' if alias.name in ('system', 'popen') else 'S606'
                self.issues.append({
                    'line': node.lineno, 'col': node.col_offset, 'type': 'suspicious_import',
                    'name': f"{node.module}.{alias.name}",
                    'message': f"Potentially dangerous import: {node.module}.{alias.name}",
                    'code': code, 'severity': 'WARNING'
                })


class ComplexityVisitor(ast.NodeVisitor):
    """AST visitor to analyze code complexity and structure."""
    
    def __init__(self) -> None:
        """Initialize complexity visitor state."""
        self.functions: List[Dict[str, Any]] = []
        self.current_function: Optional[Dict[str, Any]] = None
        self.max_nesting_depth: int = 0
        self.current_depth: int = 0
        self.loop_depth: int = 0
        self.max_loop_depth: int = 0

    def _get_docstring(self, node: FuncDefNode) -> Optional[str]:
        """Extract docstring from function if present."""
        if (node.body and isinstance(node.body[0], ast.Expr) and
                isinstance(node.body[0].value, ast.Constant) and
                isinstance(node.body[0].value.value, str)):
            return node.body[0].value.value.strip()
        return None

    def _has_type_annotations(self, node: FuncDefNode) -> bool:
        """Check if function has type annotations."""
        if node.returns is None:
            return False
        for arg in node.args.args + node.args.posonlyargs + node.args.kwonlyargs:
            if arg.arg not in ('self', 'cls') and arg.annotation is None:
                return False
        if node.args.vararg and node.args.vararg.annotation is None:
            return False
        if node.args.kwarg and node.args.kwarg.annotation is None:
            return False
        return True

    def visit_FunctionDef(self, node: FuncDefNode) -> None:
        """Analyze function definitions."""
        args_count = (len(node.args.args) + len(node.args.posonlyargs) +
                      len(node.args.kwonlyargs) +
                      (1 if node.args.vararg else 0) +
                      (1 if node.args.kwarg else 0))

        func_info = {
            'name': node.name,
            'line': node.lineno,
            'docstring': self._get_docstring(node),
            'has_types': self._has_type_annotations(node),
            'args_count': args_count,
            'complexity': 1,
        }
        old_function = self.current_function
        self.current_function = func_info
        self._enter_scope()
        self.generic_visit(node)
        self.functions.append(func_info)
        self._exit_scope()
        self.current_function = old_function

    visit_AsyncFunctionDef = visit_FunctionDef

    def _enter_scope(self) -> None:
        """Increment depth tracking."""
        self.current_depth += 1
        self.max_nesting_depth = max(self.max_nesting_depth, self.current_depth)

    def _exit_scope(self) -> None:
        """Exit the current scope."""
        self.current_depth -= 1

    def _visit_branch(self, node: ast.AST, complexity_increase: int = 1) -> None:
        """Helper to visit control flow branches."""
        if self.current_function:
            self.current_function['complexity'] += complexity_increase
        self._enter_scope()
        self.generic_visit(node)
        self._exit_scope()

    def visit_For(self, node: ast.For) -> None:
        """Track loop nesting."""
        self.loop_depth += 1
        self.max_loop_depth = max(self.max_loop_depth, self.loop_depth)
        self._visit_branch(node)
        self.loop_depth -= 1

    def visit_While(self, node: ast.While) -> None:
        """Track while loop nesting."""
        self.loop_depth += 1
        self.max_loop_depth = max(self.max_loop_depth, self.loop_depth)
        self._visit_branch(node)
        self.loop_depth -= 1

    def visit_If(self, node: ast.If) -> None:
        """Track if-statement complexity."""
        self._visit_branch(node)

    def visit_With(self, node: ast.With) -> None:
        """Track with-statement nesting."""
        self._enter_scope()
        self.generic_visit(node)
        self._exit_scope()

    def visit_Try(self, node: ast.Try) -> None:
        """Track try-block complexity."""
        complexity = len(node.handlers) if self.current_function else 0
        self._visit_branch(node, complexity_increase=complexity)

    visit_TryStar = visit_Try  # Python 3.11+ support

    def visit_ListComp(self, node: ast.ListComp) -> None:
        """Track list comprehension complexity."""
        complexity = len(node.generators) if self.current_function else 0
        self._visit_branch(node, complexity_increase=complexity)

    visit_SetComp = visit_ListComp
    visit_DictComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp


class ASTValidator:
    """Main validator class that orchestrates all checks."""

    def __init__(self, source_code: str, file_path: str = "<unknown>",
                 max_nesting: int = 4, max_complexity: int = 10, max_loop_depth: int = 3) -> None:
        """Initialize validator with source code and thresholds."""
        self.source_code = source_code
        self.file_path = file_path
        self.max_nesting_threshold = max_nesting
        self.max_complexity_threshold = max_complexity
        self.max_loop_depth_threshold = max_loop_depth
        self.tree: Optional[ast.AST] = None
        self.report = ValidationReport(file_path=file_path)
        
        # Parse noqa comments
        self.noqa_map: Dict[int, Optional[Set[str]]] = self._parse_noqa()

    def _parse_noqa(self) -> Dict[int, Optional[Set[str]]]:
        """Parse # noqa comments into a {lineno: codes | None} map.

        Note: This uses simple string matching and will incorrectly parse
        # noqa directives that appear inside string literals. This matches
        the behavior of flake8/ruff and is rarely problematic in practice.
        """
        noqa_map: Dict[int, Optional[Set[str]]] = {}
        for lineno, line in enumerate(self.source_code.splitlines(), start=1):
            if '# noqa' not in line:
                continue
            idx = line.find('# noqa')
            comment = line[idx + 6:].strip()  # text after "# noqa"
            if comment.startswith(':'):
                # Extract specific codes: # noqa: S301, S302
                codes = {c.strip() for c in comment[1:].split(',')}
                noqa_map[lineno] = codes
            else:
                # Bare noqa: # noqa
                noqa_map[lineno] = None
        return noqa_map

    def _is_suppressed(self, lineno: int, code: str) -> bool:
        """Return True if this line/code combination is silenced by noqa."""
        if lineno not in self.noqa_map:
            return False
        codes = self.noqa_map[lineno]
        # If codes is None, it suppresses everything on that line
        if codes is None:
            return True
        return code in codes

    def validate(self) -> ValidationReport:
        """Run all validation checks."""
        if not self._check_syntax():
            return self.report
        self._check_security()
        self._check_structure()
        self._assess_overall()
        return self.report

    def _check_syntax(self) -> bool:
        """Validate syntax using ast.parse()."""
        try:
            self.tree = ast.parse(self.source_code, filename=self.file_path)
            return True
        except IndentationError as e:
            self._add_syntax_error(e)
            return False
        except SyntaxError as e:
            self._add_syntax_error(e)
            return False
        except Exception as e:
            self.report.syntax_status = "ERROR"
            self.report.syntax_errors.append(f"Parse error: {str(e)}")
            return False

    def _add_syntax_error(self, e: Exception) -> None:
        """Helper to add syntax errors to report."""
        self.report.syntax_status = "ERROR"
        self.report.syntax_errors.append(f"{type(e).__name__} at line {e.lineno}, col {e.offset}: {e.msg}")

    def _check_security(self) -> None:
        """Analyze code for security issues."""
        if self.tree is None:
            return
        visitor = SecurityVisitor()
        visitor.visit(self.tree)

        # Filter out suppressed issues before storing
        active = [
            i for i in visitor.issues
            if not self._is_suppressed(i['line'], i.get('code', ''))
        ]
        self.report.security_issues = active

        # Determine status based on active issues only
        critical = any(i['severity'] == 'CRITICAL' for i in active)
        if critical:
            self.report.security_status = "DANGEROUS"
        elif active:
            self.report.security_status = "WARNING"

    def _check_structure(self) -> None:
        """Analyze code structure and style."""
        if self.tree is None:
            return
        visitor = ComplexityVisitor()
        visitor.visit(self.tree)

        self.report.functions_found = [f['name'] for f in visitor.functions]
        self.report.max_nesting_depth = visitor.max_nesting_depth
        self.report.complexity_score = self._calculate_complexity(visitor.functions)

        self._check_function_details(visitor.functions)
        self.report.structural_issues = self._generate_structural_issues(visitor)

    def _calculate_complexity(self, functions: List[Dict[str, Any]]) -> float:
        """Calculate average complexity score."""
        total = sum(f['complexity'] for f in functions)
        return total / max(len(functions), 1)

    def _check_function_details(self, functions: List[Dict[str, Any]]) -> None:
        """Check individual function attributes like docs and types."""
        for func in functions:
            doc = func['docstring']
            if not doc or len(doc.strip()) < 10:
                self.report.functions_missing_docs.append(f"{func['name']} (line {func['line']})")

            if not func['has_types']:
                self.report.functions_missing_types.append(f"{func['name']} (line {func['line']})")

    def _generate_structural_issues(self, visitor: ComplexityVisitor) -> List[str]:
        """Generate list of structural issues based on thresholds."""
        issues = []
        if visitor.max_nesting_depth > self.max_nesting_threshold:
            issues.append(
                f"Maximum nesting depth ({visitor.max_nesting_depth}) exceeds "
                f"threshold ({self.max_nesting_threshold}). Consider refactoring."
            )
        if visitor.max_loop_depth > self.max_loop_depth_threshold:
            issues.append(
                f"Maximum loop nesting ({visitor.max_loop_depth}) exceeds "
                f"threshold ({self.max_loop_depth_threshold}). Consider extracting loops."
            )
        for func in visitor.functions:
            if func['complexity'] > self.max_complexity_threshold:
                # C901 is the standard flake8 code for complexity
                if not self._is_suppressed(func['line'], 'C901'):
                    issues.append(
                        f"Function '{func['name']}' (line {func['line']}) has complexity "
                        f"{func['complexity']} (threshold: {self.max_complexity_threshold})."
                    )
        if not self._has_module_docstring():
            issues.append("Module-level docstring is missing.")
        return issues

    def _has_module_docstring(self) -> bool:
        """Check if module has a docstring."""
        if not self.tree or not self.tree.body:
            return False
        first_node = self.tree.body[0]
        return (isinstance(first_node, ast.Expr) and
                isinstance(first_node.value, ast.Constant) and
                isinstance(first_node.value.value, str))

    def _assess_overall(self) -> None:
        """Determine overall structural adequacy."""
        issues_count = len(self.report.structural_issues)
        docs_missing = len(self.report.functions_missing_docs)
        types_missing = len(self.report.functions_missing_types)
        total_funcs = len(self.report.functions_found)
        
        if (issues_count > 2 or
                docs_missing > total_funcs * 0.5 or
                types_missing > total_funcs * 0.5):
            self.report.structural_status = "NOT SUITABLE"


def process_file(file_path: str, max_nesting: int = 4, max_complexity: int = 10, max_loop_depth: int = 3) -> ValidationReport:
    """Process a single Python file."""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            source = f.read()
    except Exception as e:
        report = ValidationReport(file_path=file_path)
        report.syntax_status = "ERROR"
        report.syntax_errors.append(f"Could not read file: {str(e)}")
        return report
    validator = ASTValidator(source, file_path, max_nesting, max_complexity, max_loop_depth)
    return validator.validate()


def process_directory(directory: str, recursive: bool = True,
                      max_nesting: int = 4, max_complexity: int = 10, max_loop_depth: int = 3) -> List[ValidationReport]:
    """Process all Python files in a directory."""
    reports = []
    path = Path(directory)
    pattern = "**/*.py" if recursive else "*.py"
    
    for py_file in path.glob(pattern):
        if py_file.is_file() and not _should_skip(py_file):
            reports.append(process_file(str(py_file), max_nesting, max_complexity, max_loop_depth))
    return reports

def _should_skip(path: Path) -> bool:
    """Check if a path should be skipped based on common exclusions."""
    skip_dirs = {'venv', 'env', '__pycache__', '.git'}
    return any(part.startswith('.') or part in skip_dirs for part in path.parts)


def print_summary(reports: List[ValidationReport]) -> str:
    """Generate a summary of all reports as a string."""
    total = len(reports)
    syntax_ok = sum(1 for r in reports if r.syntax_status == "OK")
    security_clear = sum(1 for r in reports if r.security_status == "CLEAR")
    security_warn = sum(1 for r in reports if r.security_status == "WARNING")
    structural_suitable = sum(1 for r in reports if r.structural_status == "SUITABLE")

    lines = [
        "\n" + "="*60, "SUMMARY", "="*60,
        f"Total files analyzed: {total}",
        f"Syntax OK:            {syntax_ok}/{total}",
        f"Security CLEAR:       {security_clear}/{total}",
    ]
    if security_warn > 0:
        lines.append(f"Security WARNING:     {security_warn}/{total}")
    lines.extend([
        f"Structural SUITABLE:  {structural_suitable}/{total}",
        "="*60
    ])

    problematic = _get_problematic_reports(reports)
    if problematic:
        lines.append("\nFiles requiring attention:")
        for r in problematic:
            issues = _get_issue_labels(r)
            lines.append(f"  - {r.file_path}: {', '.join(issues)}")
    else:
        lines.append("\nAll files passed validation!")
    lines.append("")
    return "\n".join(lines)

def _get_problematic_reports(reports: List[ValidationReport]) -> List[ValidationReport]:
    """Filter reports that have issues."""
    return [r for r in reports if
        r.syntax_status == "ERROR" or
        r.security_status in ("DANGEROUS", "WARNING") or
        r.structural_status == "NOT SUITABLE"]

def _get_issue_labels(r: ValidationReport) -> List[str]:
    """Get issue labels for a report."""
    issues = []
    if r.syntax_status == "ERROR":
        issues.append("SYNTAX")
    if r.security_status == "DANGEROUS":
        issues.append("SECURITY (CRITICAL)")
    elif r.security_status == "WARNING":
        issues.append("SECURITY (WARNING)")
    if r.structural_status == "NOT SUITABLE":
        issues.append("STRUCTURE")
    return issues


def main() -> None:
    """Main entry point for the CLI."""
    parser = argparse.ArgumentParser(
        description="AST Validator - Static Analysis Tool for Python",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s script.py              # Validate a single file
  %(prog)s ./src                  # Validate all .py files in directory
  %(prog)s --json script.py       # Output as JSON
  %(prog)s --no-recurse ./src     # Don't recurse into subdirectories
  %(prog)s --max-complexity 15 ./src  # Override complexity threshold

Supported Noqa Codes:
  S102: exec() detected
  S307: eval() detected
  S301: Pickle usage
  S302: Marshal usage
  S605: os.system() usage
  S001: Generic dangerous call
  C901: Function too complex
"""
    )
    parser.add_argument('path', help='Python file or directory to analyze')
    parser.add_argument('--json', action='store_true', help='Output results as JSON')
    parser.add_argument('--no-recurse', action='store_true', help='Do not recurse into subdirectories')
    parser.add_argument('--output', '-o', type=str, help='Write output to file')
    parser.add_argument('--max-nesting', type=int, default=4, help='Max nesting depth (default: 4)')
    parser.add_argument('--max-complexity', type=int, default=10, help='Max complexity (default: 10)')
    parser.add_argument('--max-loop-depth', type=int, default=3, help='Max loop depth (default: 3)')
    
    args = parser.parse_args()
    reports = _load_reports(args)

    if not reports:
        print(f"No Python files found in '{args.path}'.", file=sys.stderr)
        sys.exit(1)

    output = _generate_output(reports, args)
    _write_output(output, args)
    _exit_with_status(reports)


def _load_reports(args: argparse.Namespace) -> List[ValidationReport]:
    """Load reports from file or directory."""
    path = Path(args.path)
    if not path.exists():
        print(f"Error: Path '{args.path}' does not exist.", file=sys.stderr)
        sys.exit(1)
        
    if path.is_file():
        if not path.suffix == '.py':
            print(f"Warning: '{args.path}' does not have .py extension.", file=sys.stderr)
        return [process_file(str(path), args.max_nesting, args.max_complexity, args.max_loop_depth)]
    else:
        return process_directory(
            str(path), 
            recursive=not args.no_recurse,
            max_nesting=args.max_nesting,
            max_complexity=args.max_complexity,
            max_loop_depth=args.max_loop_depth
        )

def _generate_output(reports: List[ValidationReport], args: argparse.Namespace) -> str:
    """Generate the final output string."""
    if args.json:
        return json.dumps([r.to_dict() for r in reports], indent=2)
    
    output = "\n".join(r.to_text() for r in reports) + "\n"
    if len(reports) > 1:
        output += print_summary(reports)
    return output

def _write_output(output: str, args: argparse.Namespace) -> None:
    """Write output to file or stdout."""
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(output)
        print(f"Report written to: {args.output}")
    else:
        print(output)

def _exit_with_status(reports: List[ValidationReport]) -> None:
    """Exit with appropriate status code."""
    has_errors = any(
        r.syntax_status == "ERROR" or
        r.security_status == "DANGEROUS" or
        r.structural_status == "NOT SUITABLE"
        for r in reports
    )
    has_warnings = any(r.security_status == "WARNING" for r in reports)
    sys.exit(2 if has_errors else 1 if has_warnings else 0)


if __name__ == "__main__":
    main()
