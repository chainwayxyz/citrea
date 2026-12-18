use std::collections::HashMap;
use std::future::Future;
use std::time::Instant;

use jsonrpsee::core::server::Methods;
use jsonrpsee::server::middleware::rpc::{
    Batch, BatchEntry, MethodResponse, Notification, Request, RpcServiceT,
};
use metrics::{counter, histogram};
use serde_json::Value;

/// Wraps an inner RPC service and records response times
#[derive(Debug, Clone)]
pub struct RpcMetrics<S> {
    service: S,
    methods: Methods,
}

impl<S> RpcMetrics<S> {
    pub fn new(service: S, methods: Methods) -> Self {
        Self { service, methods }
    }

    fn method_label(&self, name: &str) -> &'static str {
        self.methods
            .method_with_name(name)
            .map_or("unknown", |(name, _)| name)
    }
}

impl<S> RpcServiceT for RpcMetrics<S>
where
    S: RpcServiceT<
            MethodResponse = MethodResponse,
            NotificationResponse = MethodResponse,
            BatchResponse = MethodResponse,
        > + Send
        + Sync
        + Clone
        + 'static,
{
    type MethodResponse = MethodResponse;
    type NotificationResponse = MethodResponse;
    type BatchResponse = MethodResponse;

    fn call<'a>(&self, req: Request<'a>) -> impl Future<Output = Self::MethodResponse> + Send + 'a {
        let service = self.service.clone();
        let method_name = self.method_label(req.method_name());
        let start = Instant::now();

        async move {
            let response = service.call(req).await;

            let elapsed = start.elapsed().as_secs_f64();
            let success = response.is_success();
            record_rpc_metrics(method_name, success, elapsed);

            response
        }
    }

    fn batch<'a>(&self, batch: Batch<'a>) -> impl Future<Output = Self::BatchResponse> + Send + 'a {
        let service = self.service.clone();
        let calls: Vec<(String, &str)> = batch
            .iter()
            .filter_map(|entry| match entry {
                Ok(BatchEntry::Call(req)) => {
                    let id =
                        serde_json::to_string(&req.id()).unwrap_or_else(|_| req.id().to_string());
                    Some((id, self.method_label(req.method_name())))
                }
                _ => None,
            })
            .collect();
        let start = Instant::now();

        async move {
            let response = service.batch(batch).await;
            let elapsed = start.elapsed().as_secs_f64();
            if calls.is_empty() {
                record_rpc_metrics("batch", is_batch_success(&response), elapsed);
            } else {
                let success_by_id = batch_call_success_by_id(&response);
                let batch_success = is_batch_success(&response);

                for (id, method_name) in calls {
                    let success = success_by_id
                        .as_ref()
                        .and_then(|success_by_id| success_by_id.get(&id).copied())
                        .unwrap_or(batch_success);
                    record_rpc_metrics(method_name, success, elapsed);
                }
            }

            response
        }
    }

    fn notification<'a>(
        &self,
        notification: Notification<'a>,
    ) -> impl Future<Output = Self::NotificationResponse> + Send + 'a {
        self.service.notification(notification)
    }
}

fn record_rpc_metrics(method_name: &'static str, success: bool, elapsed: f64) {
    let success = success.to_string();
    counter!(
        "rpc_requests_total",
        "method" => method_name,
        "success" => success.clone(),
    )
    .increment(1);
    histogram!(
        "rpc_response_time_seconds",
        "method" => method_name,
        "success" => success,
    )
    .record(elapsed);
}

fn is_batch_success(response: &MethodResponse) -> bool {
    if response.is_notification() {
        return true;
    }
    if !response.is_batch() {
        return response.is_success();
    }

    let Ok(value) = serde_json::from_str::<Value>(response.as_json().get()) else {
        return response.is_success();
    };

    match value {
        Value::Array(entries) => entries.iter().all(|entry| match entry {
            Value::Object(entry) => !entry.contains_key("error"),
            _ => false,
        }),
        Value::Object(entry) => !entry.contains_key("error"),
        _ => false,
    }
}

fn batch_call_success_by_id(response: &MethodResponse) -> Option<HashMap<String, bool>> {
    if !response.is_batch() {
        return None;
    }

    let Ok(value) = serde_json::from_str::<Value>(response.as_json().get()) else {
        return None;
    };
    let Value::Array(entries) = value else {
        return None;
    };

    let mut success_by_id = HashMap::new();
    for entry in entries {
        let Value::Object(entry) = entry else {
            continue;
        };

        let Some(id) = entry.get("id") else {
            continue;
        };

        let Ok(id) = serde_json::to_string(id) else {
            continue;
        };

        success_by_id.insert(id, !entry.contains_key("error"));
    }

    Some(success_by_id)
}

#[cfg(test)]
mod tests {
    use jsonrpsee::core::client::{ClientT, Error};
    use jsonrpsee::http_client::HttpClientBuilder;
    use jsonrpsee::server::middleware::rpc::RpcServiceBuilder;
    use jsonrpsee::server::ServerBuilder;
    use jsonrpsee::types::error::{ErrorCode, ErrorObjectOwned};
    use jsonrpsee::{rpc_params, RpcModule};
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;

    #[test]
    fn method_labels_are_bounded_by_registered_methods() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();

        // Keep the server and its recorder on the same thread.
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let mut methods = RpcModule::new(());
                    methods
                        .register_method("test_success", |_, _, _| true)
                        .unwrap();
                    methods
                        .register_alias("test_alias", "test_success")
                        .unwrap();
                    methods
                        .register_method("test_failure", |_, _, _| {
                            Err::<(), _>(ErrorObjectOwned::from(ErrorCode::MethodNotFound))
                        })
                        .unwrap();

                    let registered_methods: Methods = methods.clone().into();
                    let server = ServerBuilder::default()
                        .set_rpc_middleware(RpcServiceBuilder::new().layer_fn(move |service| {
                            RpcMetrics::new(service, registered_methods.clone())
                        }))
                        .build("127.0.0.1:0")
                        .await
                        .unwrap();
                    let address = server.local_addr().unwrap();
                    let handle = server.start(methods);
                    let client = HttpClientBuilder::default()
                        .build(format!("http://{address}"))
                        .unwrap();

                    for name in ["test_success", "test_alias"] {
                        assert!(client
                            .request::<bool, _>(name, rpc_params![])
                            .await
                            .unwrap());
                    }

                    let unknown_names: Vec<_> = (0..100)
                        .map(|i| format!("unknown_{i}"))
                        .chain([
                            String::new(),
                            "x".repeat(65_536),
                            "test_success_未知".into(),
                        ])
                        .collect();
                    for name in unknown_names
                        .iter()
                        .map(String::as_str)
                        .chain(["test_failure"])
                    {
                        let error = client
                            .request::<bool, _>(name, rpc_params![])
                            .await
                            .unwrap_err();
                        assert!(matches!(error, Error::Call(error) if error.code() == -32601));
                    }

                    handle.stop().unwrap();
                    handle.stopped().await;
                });
        });

        let snapshot = snapshotter.snapshot().into_vec();
        // A counter and a histogram for each registered method and the unknown bucket.
        assert_eq!(snapshot.len(), 8);
        for (key, _, _, value) in snapshot {
            let labels: Vec<_> = key.key().labels().map(|l| (l.key(), l.value())).collect();
            let count = match labels.as_slice() {
                [("method", "unknown"), ("success", "false")] => 103,
                [("method", "test_success" | "test_alias"), ("success", "true")]
                | [("method", "test_failure"), ("success", "false")] => 1,
                _ => panic!("unexpected metric labels: {labels:?}"),
            };
            match (key.key().name(), value) {
                ("rpc_requests_total", DebugValue::Counter(value)) => assert_eq!(value, count),
                ("rpc_response_time_seconds", DebugValue::Histogram(values)) => {
                    assert_eq!(values.len() as u64, count);
                }
                (name, value) => panic!("unexpected metric: {name} {value:?}"),
            }
        }
    }
}
