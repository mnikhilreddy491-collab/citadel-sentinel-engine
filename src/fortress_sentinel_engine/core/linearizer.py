# C3 Method Resolution Order Linearizer
from fortress_sentinel_engine.core.exceptions import CycleError, InconsistentMROError

def check_policy_cycles(load_policy_func, start_id: str):
    visited = set()
    stack = set()
    
    def dfs(pid):
        visited.add(pid)
        stack.add(pid)
        policy = load_policy_func(pid)
        for parent in policy.get("inherits", []):
            if parent in stack:
                raise CycleError(f"Cycle detected: {parent}")
            if parent not in visited:
                dfs(parent)
        stack.remove(pid)
        
    dfs(start_id)

def merge_lists(lists, load_policy_func=None):
    result = []
    lists = [list(lst) for lst in lists if lst]
    while lists:
        candidates = []
        for lst in lists:
            head = lst[0]
            in_tail = False
            for other_lst in lists:
                if head in other_lst[1:]:
                    in_tail = True
                    break
            if not in_tail:
                if head not in candidates:
                    candidates.append(head)
        if not candidates:
            raise InconsistentMROError("Inconsistent hierarchy MRO")
        
        # Tie-breaker logic:
        # If load_policy_func is provided, we sort candidates by policy weight (descending),
        # then by lexicographical order (ascending). Otherwise just lexicographical order.
        if len(candidates) > 1:
            def get_sort_key(cid):
                weight = 0
                if load_policy_func:
                    try:
                        p = load_policy_func(cid)
                        weight = p.get("weight", 0)
                    except Exception:
                        pass
                # descending weight, ascending name
                return (-weight, cid)
            candidates.sort(key=get_sort_key)
            
        candidate = candidates[0]
        result.append(candidate)
        new_lists = []
        for lst in lists:
            if lst[0] == candidate:
                lst = lst[1:]
            if lst:
                new_lists.append(lst)
        lists = new_lists
    return result

def get_mro(load_policy_func, policy_id: str, memo=None) -> list:
    if memo is None:
        memo = {}
        check_policy_cycles(load_policy_func, policy_id)
    if policy_id in memo:
        return memo[policy_id]
        
    policy = load_policy_func(policy_id)
    parents = policy.get("inherits", [])
    if not parents:
        res = [policy_id]
    else:
        parent_mros = [get_mro(load_policy_func, p, memo) for p in parents]
        res = [policy_id] + merge_lists(parent_mros + [parents], load_policy_func)
        
    memo[policy_id] = res
    return res
