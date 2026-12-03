"""
Client for the TAMU AI Chat API (an OpenAI-compatible /api/chat/completions endpoint).

Only the standard library is used, so nothing needs to be installed on Grace.

Credentials come from the environment, never from files in the repository:
    TAMUS_AI_CHAT_API_KEY        the API key
    TAMUS_AI_CHAT_API_ENDPOINT   defaults to https://chat-api.tamu.ai

Every call is appended to an LLM log (JSON lines) with the model, the prompt and response files, token usage and
latency, so a run can be audited and its token spend reconstructed.
"""

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field

DEFAULT_ENDPOINT = 'https://chat-api.tamu.ai'


class LLMError(RuntimeError):
    """The request failed and retrying did not help."""


class BudgetExhausted(LLMError):
    """The configured call or token budget is used up, or the API refused for quota or rate reasons.

    The search saves its state and stops; rerunning the same command later resumes where it left off.
    """


@dataclass
class Usage:
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total_tokens(self):
        return self.prompt_tokens + self.completion_tokens


@dataclass
class LLMResponse:
    text: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_s: float = 0.0
    raw: dict = field(default_factory=dict)
    finish_reason: str = ''

    @property
    def truncated(self):
        """The model stopped at max_tokens (reasoning tokens count toward it), so the answer is incomplete."""
        return self.finish_reason in ('length', 'max_tokens')


def _estimate_tokens(text):
    # Used only when the API does not report usage; about 4 characters per token for code and English
    return max(1, len(text) // 4)


USER_AGENT = 'cache-hierarchy-agent/1.0 (urllib)'


class ChatClient:
    """
    Minimal chat-completions client with retries, a call/token budget and a JSONL log.

    budget_calls / budget_tokens: 0 means unlimited. Usage from earlier sessions of the same run can be passed in
    `prior_usage`, so the budget covers the whole run rather than one invocation.
    """

    def __init__(self, model, log_path=None, temperature=0.7, max_output_tokens=8192, timeout_s=600, retries=4,
                 budget_calls=0, budget_tokens=0, prior_usage=None, api_key=None, endpoint=None, reasoning_effort=''):
        self.model = model
        self.reasoning_effort = reasoning_effort
        self.temperature = temperature
        self.max_output_tokens = max_output_tokens
        self.timeout_s = timeout_s
        self.retries = retries
        self.budget_calls = budget_calls
        self.budget_tokens = budget_tokens
        self.usage = prior_usage or Usage()
        self.log_path = log_path
        self.api_key = api_key if api_key is not None else os.environ.get('TAMUS_AI_CHAT_API_KEY', '')
        self.endpoint = (endpoint or os.environ.get('TAMUS_AI_CHAT_API_ENDPOINT') or DEFAULT_ENDPOINT).rstrip('/')

    # -- HTTP -------------------------------------------------------------------------------------------------------

    def _request(self, method, path, body=None):
        if not self.api_key:
            raise LLMError('TAMUS_AI_CHAT_API_KEY is not set in the environment')
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.endpoint + path, data=data, method=method)
        req.add_header('Authorization', f'Bearer {self.api_key}')
        req.add_header('Content-Type', 'application/json')
        req.add_header('Accept', 'application/json')
        # The endpoint sits behind a proxy that rejects Python's default "Python-urllib/3.x" user agent with a 403.
        req.add_header('User-Agent', USER_AGENT)
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            return json.loads(resp.read().decode())

    def list_models(self):
        try:
            result = self._request('GET', '/api/models')
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors='replace')[:500]
            hint = ' (check TAMUS_AI_CHAT_API_KEY)' if e.code in (401, 403) else ''
            raise LLMError(f'GET /api/models failed: HTTP {e.code}{hint}: {detail}') from e
        models = result.get('data', result) if isinstance(result, dict) else result
        return sorted(m.get('id', str(m)) if isinstance(m, dict) else str(m) for m in models)

    # -- Chat -------------------------------------------------------------------------------------------------------

    def _check_budget(self):
        if self.budget_calls and self.usage.calls >= self.budget_calls:
            raise BudgetExhausted(f'call budget reached ({self.usage.calls}/{self.budget_calls})')
        if self.budget_tokens and self.usage.total_tokens >= self.budget_tokens:
            raise BudgetExhausted(f'token budget reached ({self.usage.total_tokens}/{self.budget_tokens})')

    def chat(self, messages, purpose='', log_dir=None, model=None, temperature=None):
        """Send one chat request. `purpose` and `log_dir` are only used for logging."""
        self._check_budget()
        model = model or self.model
        # The endpoint caches responses by prompt and ignores temperature for the cache: identical prompts (same parents,
        # same history within a generation) came back as identical, instant answers. A unique tag defeats the cache.
        sent = [dict(m) for m in messages]
        sent[-1]['content'] = sent[-1]['content'] + f'\n\n[request {uuid.uuid4().hex[:16]}]'
        body = {
            'model': model,
            'stream': False,
            'messages': sent,
            'temperature': self.temperature if temperature is None else temperature,
            'max_tokens': self.max_output_tokens,
        }
        if self.reasoning_effort:
            body['reasoning_effort'] = self.reasoning_effort

        last_error = None
        for attempt in range(self.retries + 1):
            start = time.time()
            try:
                raw = self._request('POST', '/api/chat/completions', body)
                break
            except urllib.error.HTTPError as e:
                detail = e.read().decode(errors='replace')[:500]
                last_error = f'HTTP {e.code}: {detail}'
                if e.code in (401, 403):
                    raise LLMError(f'authentication failed ({last_error}); check TAMUS_AI_CHAT_API_KEY') from e
                if e.code == 402 or 'quota' in detail.lower() or 'budget' in detail.lower() or 'limit exceeded' in detail.lower():
                    raise BudgetExhausted(f'the API refused for quota reasons: {last_error}') from e
                if e.code == 400:
                    raise LLMError(f'bad request ({last_error}); check the model name with `python -m harness models`') from e
                # 429 and 5xx: back off and retry
            except (urllib.error.URLError, TimeoutError, ConnectionError, json.JSONDecodeError) as e:
                last_error = f'{type(e).__name__}: {e}'
            if attempt < self.retries:
                time.sleep(min(300, 15 * 2 ** attempt))
        else:
            if last_error and last_error.startswith('HTTP 429'):
                raise BudgetExhausted(f'rate limited after {self.retries} retries: {last_error}')
            raise LLMError(f'request failed after {self.retries} retries: {last_error}')

        latency = time.time() - start
        try:
            text = raw['choices'][0]['message']['content'] or ''
            finish_reason = str(raw['choices'][0].get('finish_reason') or '')
        except (KeyError, IndexError, TypeError) as e:
            raise LLMError(f'unexpected response shape: {json.dumps(raw)[:500]}') from e

        usage = raw.get('usage') or {}
        prompt_text = '\n'.join(m.get('content', '') for m in messages)
        prompt_tokens = int(usage.get('prompt_tokens') or _estimate_tokens(prompt_text))
        completion_tokens = int(usage.get('completion_tokens') or _estimate_tokens(text))
        response = LLMResponse(text=text, model=raw.get('model', model), prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
                               latency_s=latency, raw=raw, finish_reason=finish_reason)

        self.usage.calls += 1
        self.usage.prompt_tokens += prompt_tokens
        self.usage.completion_tokens += completion_tokens
        self._log(messages, response, purpose, log_dir, usage_reported=bool(usage))
        return response

    def _log(self, messages, response, purpose, log_dir, usage_reported):
        prompt_file = response_file = None
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
            stem = os.path.join(log_dir, f'{purpose or "call"}_{self.usage.calls:04d}')
            prompt_file, response_file = stem + '.prompt.json', stem + '.response.txt'
            with open(prompt_file, 'w') as f:
                json.dump(messages, f, indent=1)
            with open(response_file, 'w') as f:
                f.write(response.text)
        if self.log_path:
            os.makedirs(os.path.dirname(os.path.abspath(self.log_path)), exist_ok=True)
            record = {
                'time': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
                'purpose': purpose,
                'model': response.model,
                'prompt_sha1': hashlib.sha1(json.dumps(messages).encode()).hexdigest(),
                'prompt_file': prompt_file,
                'response_file': response_file,
                'prompt_tokens': response.prompt_tokens,
                'completion_tokens': response.completion_tokens,
                'usage_reported_by_api': usage_reported,
                'finish_reason': response.finish_reason,
                'response_chars': len(response.text),
                'latency_s': round(response.latency_s, 2),
            }
            with open(self.log_path, 'a') as f:
                f.write(json.dumps(record) + '\n')


def usage_from_log(log_path):
    """Rebuild cumulative usage from an existing LLM log, so budgets span resumed sessions."""
    usage = Usage()
    if log_path and os.path.exists(log_path):
        with open(log_path) as f:
            for line in f:
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                usage.calls += 1
                usage.prompt_tokens += r.get('prompt_tokens', 0)
                usage.completion_tokens += r.get('completion_tokens', 0)
    return usage
