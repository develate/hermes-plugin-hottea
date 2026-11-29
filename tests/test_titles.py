import sys
from types import ModuleType, SimpleNamespace

def test_group_title_sends_luna_without_reasoning_to_codex(monkeypatch):
    # The live gateway has already bootstrapped. Don't let a lazy import
    # re-exec the standalone pytest interpreter into the managed runtime.
    monkeypatch.setitem(sys.modules, 'hermes_bootstrap', ModuleType('hermes_bootstrap'))
    from agent import auxiliary_client as aux
    from agent import title_generator

    config = {'provider': 'openai-codex', 'model': 'gpt-6-luna'}
    monkeypatch.setattr(title_generator, '_title_config', lambda: config)
    monkeypatch.setattr(aux, '_get_auxiliary_task_config', lambda task: config if task == 'title_generation' else {})

    def call(*, task, messages, reasoning_config, timeout, max_tokens, **extra):
        provider, model, *_ = aux._resolve_task_provider_model(task)
        assert (provider, model, task) == ('openai-codex', 'gpt-6-luna', 'title_generation')
        assert messages[-1] == {'role': 'user', 'content': 'Plan the tea inventory'}
        base = 'https://chatgpt.com/backend-api/codex'
        kwargs = aux._build_call_kwargs(provider, model, messages, timeout=timeout, task=task,
                                        max_tokens=max_tokens, reasoning_config=reasoning_config, base_url=base)
        fake = SimpleNamespace(base_url=base)
        wire, _, _ = aux._CodexCompletionsAdapter(fake, model)._build_responses_kwargs(kwargs)
        assert wire['reasoning']['effort'] == 'none'
        assert wire['model'] == 'gpt-6-luna'
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content='{"title":"Tea Inventory Planning"}'))])

    monkeypatch.setattr(title_generator, 'call_llm', call)
    assert title_generator.generate_title('Plan the tea inventory', timeout=15) == 'Tea Inventory Planning'
