//! Members of a group on another server join, post to it and leave.

use axum::body::Body;
use http::StatusCode;
use ojak::testing::{PRIVATE_KEY_PEM, PUBLIC_KEY_PEM, Remote, client_config};
use ojak_example_group::{App, Config, Group, router};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const GROUP: &str = "https://group.test/groups/birds";

fn group() -> App {
    Group::new(Config {
        origin: "https://group.test".parse().unwrap(),
        name: "birds".to_owned(),
        private_key_pem: PRIVATE_KEY_PEM.to_owned(),
        public_key_pem: PUBLIC_KEY_PEM.to_owned(),
        client: client_config(),
    })
    .unwrap()
}

/// `activity`, delivered to the group by `member`, handled, and what came of
/// it sent: what the member's server has received since.
async fn send(group: &App, remote: &Remote, member: &str, activity: &Value) -> Vec<Value> {
    let before = remote.received().len();
    let request = remote.sign(member, &format!("{GROUP}/inbox"), activity);
    let response = router(group.clone())
        .oneshot(request.map(Body::from))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    group.worker().run_once().await.unwrap();
    group.deliverer.run_once().await.unwrap();
    remote.received().split_off(before)
}

fn follow(remote: &Remote, member: &str) -> Value {
    let actor = remote.actor(member);
    json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{actor}/follows/1"),
        "type": "Follow",
        "actor": actor.as_str(),
        "object": GROUP,
    })
}

fn post(remote: &Remote, member: &str, n: u32, to: &Value) -> Value {
    let actor = remote.actor(member);
    json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{actor}/creates/{n}"),
        "type": "Create",
        "actor": actor.as_str(),
        "object": {
            "id": format!("{actor}/notes/{n}"),
            "type": "Note",
            "attributedTo": actor.as_str(),
            "content": "<p>I saw a magpie.</p>",
            "to": to,
            "cc": [GROUP],
        },
    })
}

#[tokio::test]
async fn what_a_member_posts_is_passed_on_until_they_leave() {
    let remote = Remote::start().await;
    let group = group();
    let public = json!("as:Public");

    // A stranger's post is not passed on.
    let ignored = send(&group, &remote, "crow", &post(&remote, "crow", 1, &public)).await;
    assert!(ignored.is_empty(), "{ignored:?}");

    for member in ["crow", "magpie"] {
        let sent = send(&group, &remote, member, &follow(&remote, member)).await;
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["type"], "Accept");
    }

    let sent = send(&group, &remote, "crow", &post(&remote, "crow", 2, &public)).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["type"], "Announce");
    assert_eq!(sent[0]["actor"], GROUP);
    assert_eq!(
        sent[0]["object"],
        format!("{}/notes/2", remote.actor("crow"))
    );

    // One that is not public stays between those it was sent to.
    let private = post(&remote, "crow", 3, &json!([]));
    assert!(send(&group, &remote, "crow", &private).await.is_empty());

    let actor = remote.actor("crow");
    let undo = json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{actor}/undos/1"),
        "type": "Undo",
        "actor": actor.as_str(),
        "object": follow(&remote, "crow"),
    });
    assert!(send(&group, &remote, "crow", &undo).await.is_empty());
    let after = post(&remote, "crow", 4, &public);
    assert!(send(&group, &remote, "crow", &after).await.is_empty());
}
