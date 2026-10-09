using Xunit;

// Several suites read process-wide state (environment variables, the SDK version); run them one at a time.
[assembly: CollectionBehavior(DisableTestParallelization = true)]
