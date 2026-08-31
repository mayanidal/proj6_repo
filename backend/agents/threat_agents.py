from crewai import Agent, Crew, Task


async def analyze_threat(threat_data):
    anomaly_score = threat_data["anomaly_score"]
    risk_level = threat_data["risk_level"]
    classification = threat_data["classification"]

    analyzer = Agent(
        role="Threat Analyzer",
        goal="Analyze suspicious network activity and identify the possible behavior.",
        backstory=(
            "You are a cybersecurity analyst specialized in network "
            "anomaly detection and suspicious behavior analysis."
        ),
        verbose=False,
    )

    risk_assessor = Agent(
        role="Risk Assessment Specialist",
        goal="Assess the severity of the detected network threat.",
        backstory=(
            "You are a cybersecurity risk specialist who evaluates "
            "anomalies and determines their potential impact."
        ),
        verbose=False,
    )

    reporter = Agent(
        role="Security Reporter",
        goal="Create a concise security alert explaining the threat and recommended action.",
        backstory=(
            "You are a security incident reporting specialist. "
            "You turn technical threat information into clear security reports."
        ),
        verbose=False,
    )

    analysis_task = Task(
        description=f"""
        Analyze the following network detection result:

        Classification: {classification}
        Anomaly Score: {anomaly_score}
        Risk Level: {risk_level}

        Explain what this result indicates and identify the most likely
        suspicious behavior.
        """,
        expected_output=(
            "A short explanation of the detected network behavior "
            "and why it may be suspicious."
        ),
        agent=analyzer,
    )

    risk_task = Task(
        description=f"""
        Assess the security risk based on:

        Classification: {classification}
        Anomaly Score: {anomaly_score}
        Risk Level: {risk_level}

        Explain why this risk level is appropriate and identify the
        strongest evidence of suspicious activity.
        """,
        expected_output=(
            "A risk assessment explaining the severity and evidence."
        ),
        agent=risk_assessor,
    )

    report_task = Task(
        description="""
        Create a concise security alert based on the threat analysis
        and risk assessment.

        The report must include:

        1. Detected threat
        2. Evidence
        3. Risk level
        4. Recommended follow-up action
        """,
        expected_output=(
            "A concise security incident report with threat, evidence, "
            "risk level, and recommended action."
        ),
        agent=reporter,
    )

    crew = Crew(
        agents=[
            analyzer,
            risk_assessor,
            reporter,
        ],
        tasks=[
            analysis_task,
            risk_task,
            report_task,
        ],
        verbose=False,
    )

    result = await crew.kickoff_async()

    return str(result)
