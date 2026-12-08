TRUTHGUARD AI - QUICK START

1. Install Python if it is not already installed.
2. Open Command Prompt inside the TruthGuard_AI folder.
3. Install the required packages:

   py -m pip install -r requirements.txt

4. Make a copy of .env.example and rename the copy to .env
5. Open .env and replace the example text with your own API key:

   OPENAI_API_KEY=your_real_api_key

   Do not share your API key or upload the .env file publicly.

6. Start the website:

   py app.py

7. Open this address in your browser:

   http://127.0.0.1:5000

NOTES
- The app uses the OpenAI Responses API and the gpt-5.5 model.
- News and announcement checks use the model's web_search tool.
- An API key and API access/billing may be required.
- AI results can be wrong. Always confirm important notices from official sources.
- This is a student project starter, not a certified scam detector.
