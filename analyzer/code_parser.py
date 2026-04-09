"""
Code parser module for parsing and analyzing source code
"""

import ast
import logging
import re
from typing import Dict, List, Optional, Any, Union
from dataclasses import dataclass

from utils.config import Config


@dataclass
class CodeElement:
    """Data class for code elements"""
    type: str  # function, class, variable, import, etc.
    name: str
    line_number: int
    column_number: int
    end_line: Optional[int]
    end_column: Optional[int]
    parent: Optional[str]
    children: List[str]
    metadata: Dict[str, Any]


class CodeParser:
    """Code parser for extracting structural information from source code"""
    
    def __init__(self, config: Config):
        """Initialize the code parser"""
        self.config = config
        self.logger = logging.getLogger(__name__)
        
        # Language-specific parsers
        self.parsers = {
            'python': self._parse_python,
            'javascript': self._parse_javascript,
            'java': self._parse_java,
            'c': self._parse_c,
            'cpp': self._parse_cpp,
            'php': self._parse_php,
            'ruby': self._parse_ruby
        }
    
    def parse(self, content: str, language: str) -> List[CodeElement]:
        """Parse source code and extract structural elements"""
        try:
            parser = self.parsers.get(language.lower())
            if parser:
                return parser(content)
            else:
                self.logger.warning(f"No parser available for language: {language}")
                return []
        except Exception as e:
            self.logger.error(f"Error parsing code: {str(e)}")
            return []
    
    def _parse_python(self, content: str) -> List[CodeElement]:
        """Parse Python code"""
        elements = []
        
        try:
            tree = ast.parse(content)
            
            class PythonVisitor(ast.NodeVisitor):
                def visit(self, node):
                    element = self._extract_element(node, content)
                    if element:
                        elements.append(element)
                    self.generic_visit(node)
                
                def _extract_element(self, node, content):
                    if isinstance(node, ast.FunctionDef):
                        return CodeElement(
                            type='function',
                            name=node.name,
                            line_number=node.lineno,
                            column_number=node.col_offset,
                            end_line=getattr(node, 'end_lineno', None),
                            end_column=getattr(node, 'end_col_offset', None),
                            parent=None,
                            children=[],
                            metadata={
                                'args': [arg.arg for arg in node.args.args],
                                'decorators': [d.id for d in node.decorator_list if isinstance(d, ast.Name)],
                                'returns': ast.unparse(node.returns) if hasattr(ast, 'unparse') and node.returns else None
                            }
                        )
                    elif isinstance(node, ast.ClassDef):
                        return CodeElement(
                            type='class',
                            name=node.name,
                            line_number=node.lineno,
                            column_number=node.col_offset,
                            end_line=getattr(node, 'end_lineno', None),
                            end_column=getattr(node, 'end_col_offset', None),
                            parent=None,
                            children=[],
                            metadata={
                                'bases': [base.id for base in node.bases if isinstance(base, ast.Name)],
                                'decorators': [d.id for d in node.decorator_list if isinstance(d, ast.Name)]
                            }
                        )
                    elif isinstance(node, ast.Import):
                        return CodeElement(
                            type='import',
                            name=', '.join([alias.name for alias in node.names]),
                            line_number=node.lineno,
                            column_number=node.col_offset,
                            end_line=getattr(node, 'end_lineno', None),
                            end_column=getattr(node, 'end_col_offset', None),
                            parent=None,
                            children=[],
                            metadata={
                                'modules': [alias.name for alias in node.names],
                                'aliases': {alias.name: alias.asname for alias in node.names if alias.asname}
                            }
                        )
                    elif isinstance(node, ast.ImportFrom):
                        return CodeElement(
                            type='import_from',
                            name=f"from {node.module}",
                            line_number=node.lineno,
                            column_number=node.col_offset,
                            end_line=getattr(node, 'end_lineno', None),
                            end_column=getattr(node, 'end_col_offset', None),
                            parent=None,
                            children=[],
                            metadata={
                                'module': node.module,
                                'names': [alias.name for alias in node.names],
                                'aliases': {alias.name: alias.asname for alias in node.names if alias.asname}
                            }
                        )
                    elif isinstance(node, ast.Assign):
                        targets = []
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                targets.append(target.id)
                        
                        if targets:
                            return CodeElement(
                                type='assignment',
                                name=', '.join(targets),
                                line_number=node.lineno,
                                column_number=node.col_offset,
                                end_line=getattr(node, 'end_lineno', None),
                                end_column=getattr(node, 'end_col_offset', None),
                                parent=None,
                                children=[],
                                metadata={
                                    'targets': targets,
                                    'value_type': type(node.value).__name__
                                }
                            )
                    return None
            
            visitor = PythonVisitor()
            visitor.visit(tree)
            
        except Exception as e:
            self.logger.error(f"Error parsing Python code: {str(e)}")
        
        return elements
    
    def _parse_javascript(self, content: str) -> List[CodeElement]:
        """Parse JavaScript code"""
        elements = []
        
        try:
            # Function patterns
            function_pattern = r'function\s+(\w+)\s*\([^)]*\)\s*\{'
            for match in re.finditer(function_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='function',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
            # Variable declarations
            var_pattern = r'(?:var|let|const)\s+(\w+)\s*='
            for match in re.finditer(var_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='variable',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
            # Class declarations
            class_pattern = r'class\s+(\w+)(?:\s+extends\s+(\w+))?\s*\{'
            for match in re.finditer(class_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='class',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={'extends': match.group(2)}
                ))
            
        except Exception as e:
            self.logger.error(f"Error parsing JavaScript code: {str(e)}")
        
        return elements
    
    def _parse_java(self, content: str) -> List[CodeElement]:
        """Parse Java code"""
        elements = []
        
        try:
            # Class patterns
            class_pattern = r'(?:public\s+|private\s+|protected\s+)?(?:abstract\s+|final\s+)?class\s+(\w+)(?:\s+extends\s+(\w+))?(?:\s+implements\s+([^{]+))?\s*\{'
            for match in re.finditer(class_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='class',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={
                        'extends': match.group(2),
                        'implements': match.group(3).split(',') if match.group(3) else []
                    }
                ))
            
            # Method patterns
            method_pattern = r'(?:public\s+|private\s+|protected\s+)?(?:static\s+)?(?:final\s+)?(?:abstract\s+)?(?:\w+\s+)?(\w+)\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\s*\{'
            for match in re.finditer(method_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='method',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
            # Field patterns
            field_pattern = r'(?:public\s+|private\s+|protected\s+)?(?:static\s+)?(?:final\s+)?(\w+(?:<[^>]+>)?)\s+(\w+)\s*(?:=|;)'
            for match in re.finditer(field_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='field',
                    name=match.group(2),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={'type': match.group(1)}
                ))
            
        except Exception as e:
            self.logger.error(f"Error parsing Java code: {str(e)}")
        
        return elements
    
    def _parse_c(self, content: str) -> List[CodeElement]:
        """Parse C code"""
        elements = []
        
        try:
            # Function patterns
            function_pattern = r'\w+(?:\s*\*)?\s+(\w+)\s*\([^)]*\)\s*\{'
            for match in re.finditer(function_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='function',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
            # Variable patterns
            var_pattern = r'\w+(?:\s*\*)+\s+(\w+)\s*(?:=|;)'
            for match in re.finditer(var_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='variable',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
            # Struct patterns
            struct_pattern = r'typedef\s+struct\s+\w*\s*\{[^}]*\}\s*(\w+);'
            for match in re.finditer(struct_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='struct',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
        except Exception as e:
            self.logger.error(f"Error parsing C code: {str(e)}")
        
        return elements
    
    def _parse_cpp(self, content: str) -> List[CodeElement]:
        """Parse C++ code"""
        elements = []
        
        try:
            # Class patterns
            class_pattern = r'class\s+(\w+)(?:\s*:\s*public\s+\w+)?\s*\{'
            for match in re.finditer(class_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='class',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
            # Function patterns (including member functions)
            function_pattern = r'\w+(?:\s*\*)*\s+(?:\w+::)?(\w+)\s*\([^)]*\)\s*(?:const\s*)?\{'
            for match in re.finditer(function_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='function',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
            # Include patterns
            include_pattern = r'#include\s*[<"]([^>"]+)[>"]'
            for match in re.finditer(include_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='include',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
        except Exception as e:
            self.logger.error(f"Error parsing C++ code: {str(e)}")
        
        return elements
    
    def _parse_php(self, content: str) -> List[CodeElement]:
        """Parse PHP code"""
        elements = []
        
        try:
            # Function patterns
            function_pattern = r'function\s+(\w+)\s*\([^)]*\)\s*\{'
            for match in re.finditer(function_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='function',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
            # Class patterns
            class_pattern = r'class\s+(\w+)(?:\s+extends\s+(\w+))?\s*\{'
            for match in re.finditer(class_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='class',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={'extends': match.group(2)}
                ))
            
            # Variable patterns
            var_pattern = r'\$(\w+)\s*='
            for match in re.finditer(var_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='variable',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
        except Exception as e:
            self.logger.error(f"Error parsing PHP code: {str(e)}")
        
        return elements
    
    def _parse_ruby(self, content: str) -> List[CodeElement]:
        """Parse Ruby code"""
        elements = []
        
        try:
            # Method patterns
            method_pattern = r'def\s+(\w+)(?:\s*\([^)]*\))?'
            for match in re.finditer(method_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='method',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
            # Class patterns
            class_pattern = r'class\s+(\w+)(?:\s*<\s*(\w+))?'
            for match in re.finditer(class_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='class',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={'inherits': match.group(2)}
                ))
            
            # Module patterns
            module_pattern = r'module\s+(\w+)'
            for match in re.finditer(module_pattern, content):
                line_num = content[:match.start()].count('\n') + 1
                col_num = match.start() - content.rfind('\n', 0, match.start()) - 1
                
                elements.append(CodeElement(
                    type='module',
                    name=match.group(1),
                    line_number=line_num,
                    column_number=col_num,
                    end_line=None,
                    end_column=None,
                    parent=None,
                    children=[],
                    metadata={}
                ))
            
        except Exception as e:
            self.logger.error(f"Error parsing Ruby code: {str(e)}")
        
        return elements
    
    def extract_dependencies(self, content: str, language: str) -> List[str]:
        """Extract dependencies from source code"""
        dependencies = []
        
        try:
            if language == 'python':
                # Extract import statements
                import_pattern = r'^(?:from\s+(\w+)|import\s+(\w+))'
                for match in re.finditer(import_pattern, content, re.MULTILINE):
                    module = match.group(1) or match.group(2)
                    if module and module not in dependencies:
                        dependencies.append(module)
            
            elif language in ['javascript', 'typescript']:
                # Extract require/import statements
                require_pattern = r'require\([\'"]([^\'"]+)[\'"]'
                for match in re.finditer(require_pattern, content):
                    dep = match.group(1)
                    if dep not in dependencies:
                        dependencies.append(dep)
                
                import_pattern = r'import.*from\s+[\'"]([^\'"]+)[\'"]'
                for match in re.finditer(import_pattern, content):
                    dep = match.group(1)
                    if dep not in dependencies:
                        dependencies.append(dep)
            
            elif language == 'java':
                # Extract import statements
                import_pattern = r'import\s+([^;]+);'
                for match in re.finditer(import_pattern, content):
                    dep = match.group(1)
                    if dep not in dependencies:
                        dependencies.append(dep)
            
            elif language in ['c', 'cpp']:
                # Extract include statements
                include_pattern = r'#include\s*[<"]([^>"]+)[>"]'
                for match in re.finditer(include_pattern, content):
                    dep = match.group(1)
                    if dep not in dependencies:
                        dependencies.append(dep)
            
            elif language == 'php':
                # Extract require/include statements
                require_pattern = r'(?:require|include)(?:_once)?\s*[\'"]([^\'"]+)[\'"]'
                for match in re.finditer(require_pattern, content):
                    dep = match.group(1)
                    if dep not in dependencies:
                        dependencies.append(dep)
            
        except Exception as e:
            self.logger.error(f"Error extracting dependencies: {str(e)}")
        
        return dependencies
    
    def extract_strings(self, content: str) -> List[str]:
        """Extract string literals from source code"""
        strings = []
        
        try:
            # Extract both single and double quoted strings
            string_patterns = [
                r'\'((?:\\\'|[^\'])*)\'',
                r'"((?:\\"|[^"])*)"'
            ]
            
            for pattern in string_patterns:
                for match in re.finditer(pattern, content):
                    string_value = match.group(1)
                    if string_value and len(string_value) > 0:
                        strings.append(string_value)
            
        except Exception as e:
            self.logger.error(f"Error extracting strings: {str(e)}")
        
        return strings
    
    def extract_comments(self, content: str, language: str) -> List[str]:
        """Extract comments from source code"""
        comments = []
        
        try:
            if language in ['python', 'ruby', 'bash']:
                # Single-line comments
                comment_pattern = r'#(.*)'
                for match in re.finditer(comment_pattern, content):
                    comment = match.group(1).strip()
                    if comment:
                        comments.append(comment)
            
            elif language in ['javascript', 'typescript', 'java', 'c', 'cpp', 'php']:
                # Single-line comments
                comment_pattern = r'//(.*)'
                for match in re.finditer(comment_pattern, content):
                    comment = match.group(1).strip()
                    if comment:
                        comments.append(comment)
                
                # Multi-line comments
                multiline_pattern = r'/\*(.*?)\*/'
                for match in re.finditer(multiline_pattern, content, re.DOTALL):
                    comment = match.group(1).strip()
                    if comment:
                        comments.extend([line.strip() for line in comment.split('\n') if line.strip()])
            
        except Exception as e:
            self.logger.error(f"Error extracting comments: {str(e)}")
        
        return comments
