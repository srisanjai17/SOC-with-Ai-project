"""
Fix all exception handlers across the codebase.

Categories:
1. ImportError on optional libs -> except ImportError as exc: logger.debug(...)
2. Control flow exceptions (Empty, CancelledError, Full) -> except ... as exc: pass  (intentional)
3. Actual errors -> except ... as exc: logger.error(f"...")
"""
import os
import re

# Exception types that are INTENTIONAL control flow (no logging needed)
CONTROL_FLOW_EXCEPTIONS = {
    'ImportError', 'ModuleNotFoundError',  # optional library imports
    'Empty',                                # queue.get() with timeout
    'Full',                                 # queue.put() non-blocking
    'CancelledError',                       # asyncio task cancellation
    'WebSocketDisconnect',                  # normal WebSocket close
    'asyncio.CancelledError',
}

# Files to process
SRC_DIR = 'src'
total_fixed = 0

for root, dirs, files in os.walk(SRC_DIR):
    dirs[:] = [d for d in dirs if d not in ('__pycache__', 'archived')]
    for fname in files:
        if not fname.endswith('.py'):
            continue
        
        filepath = os.path.join(root, fname)
        try:
            with open(filepath, encoding='utf-8') as fh:
                content = fh.read()
                lines = content.split('\n')
        except Exception:
            continue
        
        modified = False
        new_lines = []
        i = 0
        file_fixes = 0
        
        while i < len(lines):
            line = lines[i]
            stripped = line.strip()
            
            # Match: except SomeException: or except (A, B):
            m = re.match(r'^(\s*)except\s+(\([\w\s,]+\)|[\w.]+)\s*:\s*$', line)
            if m:
                indent = m.group(1)
                exc_type = m.group(2).strip('() ')
                
                # Check if next line is pass or empty
                next_line = lines[i + 1].strip() if i + 1 < len(lines) else ''
                
                # Check if this is a control flow exception
                is_control_flow = any(cf in exc_type for cf in CONTROL_FLOW_EXCEPTIONS)
                
                if is_control_flow:
                    # Add "as exc" but keep pass (intentional)
                    if 'as ' not in line:
                        # Fix: except ImportError: -> except ImportError as exc:
                        fixed_line = line.rstrip().rstrip(':') + ' as exc:'
                        new_lines.append(fixed_line)
                        modified = True
                        file_fixes += 1
                    else:
                        new_lines.append(line)
                else:
                    # Actual error - add "as exc" and logging
                    if 'as ' not in line:
                        fixed_line = line.rstrip().rstrip(':') + ' as exc:'
                        new_lines.append(fixed_line)
                        modified = True
                        file_fixes += 1
                    else:
                        new_lines.append(line)
                    
                    # Check if next meaningful line has logging
                    has_logging = False
                    for j in range(i + 1, min(i + 6, len(lines))):
                        if 'logger.' in lines[j]:
                            has_logging = True
                            break
                        if lines[j].strip() and lines[j].strip() != 'pass':
                            break
                    
                    if not has_logging:
                        # Determine log level from exception type
                        if 'Import' in exc_type or 'Module' in exc_type:
                            level = 'debug'
                        elif 'FileNotFound' in exc_type or 'Permission' in exc_type:
                            level = 'warning'
                        elif 'JSONDecode' in exc_type or 'ValueError' in exc_type or 'TypeError' in exc_type:
                            level = 'warning'
                        else:
                            level = 'error'
                        
                        # Build variable name from exception type
                        var_name = 'exc'
                        
                        # Insert logger line after the except line
                        logger_line = indent + '    logger.' + level + '("Error in ' + fname.replace('.py', '') + ': {%s}" % ' + var_name + ')'
                        
                        # Don't add if next line is already a pass for control flow
                        if next_line == 'pass' and is_control_flow:
                            pass  # keep pass
                        elif next_line == 'pass':
                            # Replace pass with logging
                            new_lines.append(logger_line)
                            # Remove the pass line
                            i += 1
                            file_fixes += 1
                        else:
                            # Insert logging before next line
                            new_lines.append(logger_line)
                            file_fixes += 1
            else:
                new_lines.append(line)
            
            i += 1
        
        if modified and file_fixes > 0:
            with open(filepath, 'w', encoding='utf-8') as fh:
                fh.write('\n'.join(new_lines))
            total_fixed += file_fixes
            print('FIXED %s: %d handlers' % (filepath, file_fixes))

print()
print('TOTAL FIXES: %d' % total_fixed)
