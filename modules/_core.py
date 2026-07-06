import json
import urllib.request
import time

FALLBACK_MODELS = {
    "llama-3.3-70b-versatile": ["llama-3.1-8b-instant", "gemma2-9b-it"],
    "gpt-4o": ["gpt-4o-mini"],
    "deepseek-chat": ["deepseek-coder"],
}

def call_ai(api_key, api_base, model, prompt, system_prompt="You are an ISO 27001 GRC expert."):
    if not api_key:
        return None, "No API key provided"

    if "groq.com" in api_base:
        try:
            from groq import Groq
            client = Groq(api_key=api_key)
            response = client.chat.completions.create(
                messages=[{"role": "system", "content": system_prompt}, {"role": "user", "content": prompt}],
                model=model, temperature=0, max_tokens=1500, seed=42,
            )
            return response.choices[0].message.content, None
        except Exception as e:
            for fb in FALLBACK_MODELS.get(model, []):
                try:
                    response = client.chat.completions.create(
                        messages=[{"role": "system", "content": system_prompt}, {"role": "user", "content": prompt}],
                        model=fb, temperature=0, max_tokens=1500, seed=42,
                    )
                    return response.choices[0].message.content, None
                except Exception:
                    continue
            return None, f"Groq error: {str(e)[:150]}"

    models_to_try = [model] + FALLBACK_MODELS.get(model, [])
    for cm in models_to_try:
        payload = json.dumps({
            "model": cm,
            "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": prompt}],
            "temperature": 0, "max_tokens": 1500
        }).encode()
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
        for attempt in range(2):
            url = api_base.rstrip("/") + "/chat/completions"
            req = urllib.request.Request(url, data=payload, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    data = json.loads(resp.read())
                return data["choices"][0]["message"]["content"], None
            except urllib.error.HTTPError as e:
                body = ""
                try:
                    body = e.read().decode()
                except Exception:
                    pass
                if e.code == 429:
                    time.sleep((attempt + 1) * 3)
                    continue
                elif e.code == 403:
                    break
                elif e.code == 401:
                    return None, "Invalid API key (401)"
                else:
                    if cm == models_to_try[-1]:
                        return None, f"API error {e.code}: {body[:100]}"
                    break
            except Exception as e:
                if cm == models_to_try[-1]:
                    return None, str(e)
                break
    return None, "All models failed. Check API key."
