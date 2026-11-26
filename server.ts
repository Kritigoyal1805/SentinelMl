import 'dotenv/config';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI, Type, ThinkingLevel } from '@google/genai';
import { evaluateTransactionML, TransactionInput } from './src/utils/fraudEngine.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const app = express();
  const PORT = Number(process.env.PORT) || 3000;

  app.use(express.json());

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      engine: 'XGBoost-v4.2 + IsolationForest + Gemini-4-Hydrogen Deep Explainability',
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY')
    });
  });

  app.post('/api/fraud/analyze', async (req, res) => {
    try {
      const input = req.body as TransactionInput;
      if (!input || !input.merchantName || typeof input.amount !== 'number' || input.amount <= 0) {
        return res.status(400).json({ error: 'Valid merchantName and positive amount are required.' });
      }

      // 1. Run deterministic Ensemble ML Scoring Engine
      const baseAssessment = evaluateTransactionML(input);

      // 2. Augment with Gemini 4 Hydrogen Deep Forensic Analysis if API key is present
      const apiKey = process.env.GEMINI_API_KEY;
      if (apiKey && apiKey !== 'MY_GEMINI_API_KEY') {
        try {
          const ai = new GoogleGenAI({
            apiKey,
            httpOptions: {
              headers: {
                'User-Agent': 'aistudio-build'
              }
            }
          });

          const prompt = `Analyze this credit card transaction evaluated by our ensemble ML classifier:
- Transaction ID: ${baseAssessment.transactionId}
- Transaction Date & Time: ${input.transactionDateTime || 'Current timestamp'}
- Card Type & Last 4: ${input.cardType || 'Credit'} •••• ${input.cardLast4} (Daily Limit: $${input.dailyLimit}, Home Country: ${input.homeCountry})
- Merchant: ${input.merchantName} (${input.category})
- Transaction Amount: $${input.amount} (Previous Transaction Amount: $${input.previousTransactionAmount ?? 120})
- Transaction Frequency: ${input.transactionFrequency ?? input.velocityLastHour} tx in window
- Device Information: ${input.deviceInfo || 'Standard Device'} (Channel: ${input.entryMethod}, IP Mismatch: ${input.ipCountryMismatch})
- Location: ${input.location} (${input.distanceKm} km from home)
- ML Ensemble Risk Score: ${baseAssessment.riskScore}/100 (Prediction: ${baseAssessment.prediction}, Risk Classification: ${baseAssessment.riskClassification})
- Triggered Rules: ${baseAssessment.triggeredRules.join(', ') || 'None'}

Return JSON with:
1. forensicExplanation: A concise 2-sentence forensic summary.
2. suspiciousPatterns: 2-3 specific bullet points explaining suspicious or normal patterns in this transaction.
3. recommendedActions: 2-3 concrete security actions for the fraud analyst or cardholder.`;

          const response = await ai.models.generateContent({
            model: 'gemini-4-hydrogen',
            contents: prompt,
            config: {
              systemInstruction:
                'You are a Principal Financial Crimes & Credit Card Fraud ML Forensics Engine. Return strict JSON matching the requested schema.',
              thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
              responseMimeType: 'application/json',
              responseSchema: {
                type: Type.OBJECT,
                properties: {
                  forensicExplanation: {
                    type: Type.STRING,
                    description: 'Concise 2-sentence forensic explanation of the fraud analysis.'
                  },
                  suspiciousPatterns: {
                    type: Type.ARRAY,
                    items: { type: Type.STRING },
                    description: '2-3 specific explanations of suspicious or noteworthy transaction patterns.'
                  },
                  recommendedActions: {
                    type: Type.ARRAY,
                    items: { type: Type.STRING },
                    description: '2-3 concrete recommended security actions.'
                  }
                },
                required: ['forensicExplanation', 'suspiciousPatterns', 'recommendedActions']
              }
            }
          });

          const rawText = (response.text ?? '').trim();
          if (rawText) {
            const parsed = JSON.parse(rawText) as {
              forensicExplanation?: string;
              suspiciousPatterns?: string[];
              recommendedActions?: string[];
            };
            if (parsed.forensicExplanation) {
              baseAssessment.explanation = parsed.forensicExplanation.slice(0, 950);
              baseAssessment.modelArchitecture = 'XGBoost-v4.2 + Gemini-4-Hydrogen Forensic Engine';
            }
            if (parsed.suspiciousPatterns && parsed.suspiciousPatterns.length > 0) {
              baseAssessment.suspiciousPatterns = parsed.suspiciousPatterns;
            }
            if (parsed.recommendedActions && parsed.recommendedActions.length > 0) {
              baseAssessment.recommendedActions = parsed.recommendedActions;
            }
          }
        } catch (geminiError) {
          console.warn('Gemini deep explainability fallback to local ML ensemble explanation:', geminiError);
        }
      }

      return res.json(baseAssessment);
    } catch (error) {
      console.error('Error in /api/fraud/analyze:', error);
      return res.status(500).json({
        error: error instanceof Error ? error.message : 'Internal fraud analysis failure'
      });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa'
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SentinelAI Fraud Shield server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
