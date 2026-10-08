# Console mock agent

Developer tool for working on `BastionConsole` without installing the driver
and service. It implements the agent control channel (`\\.\pipe\BastionAgent.Control`)
with the real `IpcServer`, answers every console request from `fixtures.json`
and streams live process events.

```powershell
python tools\mock_agent\gen_fixtures.py out\build\Release\fixtures.json
out\build\Release\bastion_mock_agent.exe out\build\Release\fixtures.json [--scan-running]
out\build\Release\BastionConsole.exe
```

Stop the real `BastionAgent` service first (the pipe name is shared). The
fixtures are synthetic; the rule inventory is read from `rules/`.
