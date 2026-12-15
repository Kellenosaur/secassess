<?php

namespace App\Services\Ai;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use RuntimeException;

/**
 * Minimal provider-agnostic client. Asks the model for a JSON answer and
 * returns it decoded. Supported providers: Google Gemini and Groq
 * (OpenAI-compatible). Selected with AI_PROVIDER in .env.
 */
class AiClient
{
    public function provider(): string
    {
        return config('secassess.ai.provider');
    }

    public function model(): string
    {
        return (string) config('secassess.ai.'.$this->provider().'.model');
    }

    public function isConfigured(): bool
    {
        return filled(config('secassess.ai.'.$this->provider().'.key'));
    }

    /**
     * @return array{data: array, raw: string, model: string, attempts: string[]}
     */
    public function json(string $system, string $prompt): array
    {
        if (! $this->isConfigured()) {
            throw new RuntimeException('AI provider is not configured. Set AI_PROVIDER and its API key in .env.');
        }

        $attempts = [];
        [$raw, $model] = match ($this->provider()) {
            'gemini' => $this->gemini($system, $prompt, $attempts),
            'groq' => [$this->groq($system, $prompt), $this->model()],
            default => throw new RuntimeException("Unknown AI provider: {$this->provider()}"),
        };

        $data = json_decode($this->stripFences($raw), true);
        if (! is_array($data)) {
            throw new RuntimeException('The AI response was not valid JSON.');
        }

        return ['data' => $data, 'raw' => $raw, 'model' => $model, 'attempts' => $attempts];
    }

    /**
     * Tries the main model, then each fallback model when the provider is
     * overloaded (429 / 5xx) or does not answer in time.
     *
     * @return array{0: string, 1: string} [response text, model that answered]
     */
    private function gemini(string $system, string $prompt, array &$attempts): array
    {
        $cfg = config('secassess.ai.gemini');
        $models = array_values(array_unique(array_merge([$cfg['model']], $cfg['fallback_models'] ?? [])));
        $lastError = 'no model tried';

        foreach ($models as $model) {
            $generation = ['temperature' => 0.2, 'responseMimeType' => 'application/json'];
            if (str_starts_with($model, 'gemini-3')) {
                $generation['thinkingConfig'] = ['thinkingLevel' => 'low']; // faster answers
            }

            try {
                $resp = Http::timeout(config('secassess.ai.timeout'))
                    ->withHeaders(['x-goog-api-key' => $cfg['key']])
                    ->post("{$cfg['endpoint']}/{$model}:generateContent", [
                        'systemInstruction' => ['parts' => [['text' => $system]]],
                        'contents' => [['role' => 'user', 'parts' => [['text' => $prompt]]]],
                        'generationConfig' => $generation,
                    ]);
            } catch (ConnectionException $e) {
                $attempts[] = "{$model}: no answer in time";
                $lastError = "{$model} did not answer in time";

                continue;
            }

            if (in_array($resp->status(), [429, 500, 502, 503, 504], true)) {
                $attempts[] = "{$model}: busy ({$resp->status()})";
                $lastError = "{$model} is busy ({$resp->status()}): ".mb_substr((string) $resp->json('error.message'), 0, 160);

                continue;
            }
            if (! $resp->successful()) {
                // Invalid key, bad request, etc.: retrying another model will not help.
                throw new RuntimeException('Gemini API error '.$resp->status().': '.mb_substr((string) ($resp->json('error.message') ?? $resp->body()), 0, 300));
            }

            $text = collect($resp->json('candidates.0.content.parts') ?? [])->pluck('text')->implode('');
            if ($text === '') {
                $attempts[] = "{$model}: empty response";
                $lastError = "{$model} returned an empty response";

                continue;
            }

            $attempts[] = "{$model}: ok";

            return [$text, $model];
        }

        throw new RuntimeException('Gemini is unavailable right now ('.$lastError.'). Try again in a minute.');
    }

    private function groq(string $system, string $prompt): string
    {
        $cfg = config('secassess.ai.groq');
        $resp = Http::timeout(config('secassess.ai.timeout'))
            ->withToken($cfg['key'])
            ->post($cfg['endpoint'], [
                'model' => $cfg['model'],
                'temperature' => 0.2,
                'response_format' => ['type' => 'json_object'],
                'messages' => [
                    ['role' => 'system', 'content' => $system],
                    ['role' => 'user', 'content' => $prompt],
                ],
            ]);

        if (! $resp->successful()) {
            throw new RuntimeException('Groq API error '.$resp->status().': '.mb_substr((string) ($resp->json('error.message') ?? $resp->body()), 0, 300));
        }

        return (string) $resp->json('choices.0.message.content');
    }

    private function stripFences(string $text): string
    {
        $text = trim($text);
        if (preg_match('/^```(?:json)?\s*(.*?)\s*```$/s', $text, $m)) {
            return $m[1];
        }

        return $text;
    }
}
